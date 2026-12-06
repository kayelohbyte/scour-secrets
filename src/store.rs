//! Thread-safe, concurrent one-way replacement store.
//!
//! # Concurrency Model
//!
//! The store uses [`dashmap::DashMap`] — a concurrent hash map with shard-level
//! locking (default 64 shards). This gives us:
//!
//! - **Lock-free reads** for lookups of already-mapped values.
//! - **Shard-level write locks** that are held only while inserting a new entry.
//!   With 64 shards and 8–16 threads, the probability of two threads contending
//!   on the same shard is very low.
//! - **Atomic get-or-insert** via the `entry()` API, which prevents TOCTOU races
//!   and guarantees first-writer-wins semantics.
//!
//! # Structure
//!
//! The forward map is two-level: `Category → original → sanitized`.
//!
//! ```text
//! DashMap<Category, Arc<DashMap<ZeroizingString, (CompactString, usize)>>>
//!    outer (~20 entries, always hot in cache)
//!               └── inner (one per category, holds the actual values)
//! ```
//!
//! This lets the fast-path read call `inner.get(original: &str)` without
//! constructing a temporary `String`, because `ZeroizingString: Borrow<str>`.
//! For files where the same value appears thousands of times, this eliminates
//! thousands of `malloc`/`free` cycles on the hot path.
//!
//! Replacements are **one-way only** — there is no reverse map, no mapping
//! file, and no restore capability.
//!
//! # Memory Characteristics
//!
//! At 10M unique values with average key length 20 bytes and average value
//! length 30 bytes:
//! - Forward map: 10M × (20 + 30 + ~120 DashMap overhead) ≈ 1.7 GB
//! - **Total: ~1.7 GB** — acceptable for server workloads.
//!
//! An optional `capacity_limit` can be set to prevent unbounded growth.

use crate::allowlist::AllowlistMatcher;
use crate::category::Category;
use crate::error::{Result, SanitizeError};
use crate::generator::ReplacementGenerator;
use compact_str::CompactString;
use dashmap::{DashMap, DashSet};
use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use zeroize::Zeroize;

/// Whether `value` is a redaction mask rather than a secret: three or more
/// repetitions of a single masking character (`******`, `••••••`, `######`),
/// as produced by upstream tools that scrub their own output (GitLab logs
/// mask passwords as `******`). Such a value carries no information — but
/// replaced with a realistic token it *looks* like a leaked secret, and
/// recorded in the store it becomes a literal that rewrites every future
/// mask. Two-character runs are left alone (`**` is a common glob/emphasis).
fn is_redaction_mask(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !matches!(first, '*' | '•' | '#') {
        return false;
    }
    value.chars().count() >= 3 && chars.all(|c| c == first)
}

/// An opaque cursor into the [`MappingStore`] insertion sequence.
///
/// Obtained from [`MappingStore::snapshot`] and passed to
/// [`MappingStore::iter_since`]. Using a dedicated type prevents accidentally
/// passing an unrelated `usize` (a count, an index, a capacity) to
/// `iter_since`, which would silently yield the wrong subset of entries.
/// To iterate all entries use [`StoreSnapshot::start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSnapshot(usize);

impl StoreSnapshot {
    /// A snapshot representing the beginning of the store (before any
    /// insertions). Passing this to [`MappingStore::iter_since`] yields every
    /// entry in the store — equivalent to the former `iter_since(0)`.
    #[must_use]
    pub fn start() -> Self {
        Self(0)
    }
}

impl Default for StoreSnapshot {
    fn default() -> Self {
        Self::start()
    }
}

// ---------------------------------------------------------------------------
// ZeroizingString — map key for the inner (per-category) DashMap
// ---------------------------------------------------------------------------

/// A `String` that zeroizes its heap buffer on drop.
///
/// `Zeroizing<String>` from the `zeroize` crate does not implement `Hash`,
/// so it cannot be used as a `HashMap` key. This newtype adds `Hash` while
/// keeping the zeroize-on-drop guarantee via an explicit `Drop` impl.
///
/// Implementing `Borrow<str>` allows `DashMap<ZeroizingString, _>::get(s: &str)`
/// to work without constructing a temporary `ZeroizingString` — the key insight
/// that makes the fast-path read allocation-free.
#[derive(Clone, PartialEq, Eq)]
struct ZeroizingString(String);

/// The wrapped string is an original (pre-replacement) secret value; `{:?}`
/// must never print it — not even in a failing test's assertion output.
impl std::fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ZeroizingString(<{} bytes redacted>)", self.0.len())
    }
}

impl std::hash::Hash for ZeroizingString {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Enables `DashMap<ZeroizingString, _>::get(s: &str)` — zero allocation on
/// cache hits. Correct because `ZeroizingString` delegates `Hash` and `Eq`
/// to its inner `String`, which is consistent with `str`'s `Hash` and `Eq`.
impl Borrow<str> for ZeroizingString {
    fn borrow(&self) -> &str {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Convenience type alias for the inner map
// ---------------------------------------------------------------------------

type InnerMap = DashMap<ZeroizingString, (CompactString, usize)>;

// ---------------------------------------------------------------------------
// MappingStore
// ---------------------------------------------------------------------------

/// Thread-safe concurrent one-way replacement store.
///
/// Caches forward mappings for per-run consistency (same input always
/// produces the same output within a run). There is no reverse map,
/// no journal, and no persistence — replacements are one-way only.
///
/// # Concurrency Model
///
/// The store uses [`dashmap::DashMap`] — a concurrent hash map with shard-level
/// locking (default 64 shards). This gives us:
///
/// - **Lock-free reads** for lookups of already-mapped values.
/// - **Shard-level write locks** that are held only while inserting a new entry.
///   With 64 shards and 8–16 threads, the probability of two threads contending
///   on the same shard is very low.
/// - **Atomic get-or-insert** via the `entry()` API, which prevents TOCTOU races
///   and guarantees first-writer-wins semantics.
///
/// # Structure
///
/// The forward map is two-level: `Category → original → sanitized`.
///
/// ```text
/// DashMap<Category, Arc<DashMap<ZeroizingString, (CompactString, usize)>>>
///    outer (~20 entries, always hot in cache)
///               └── inner (one per category, holds the actual values)
/// ```
///
/// This lets the fast-path read call `inner.get(original: &str)` without
/// constructing a temporary `String`, because `ZeroizingString: Borrow<str>`.
/// For files where the same value appears thousands of times, this eliminates
/// thousands of `malloc`/`free` cycles on the hot path.
///
/// Replacements are **one-way only** — there is no reverse map, no mapping
/// file, and no restore capability.
///
/// # Memory Characteristics
///
/// At 10M unique values with average key length 20 bytes and average value
/// length 30 bytes:
/// - Forward map: 10M × (20 + 30 + ~120 DashMap overhead) ≈ 1.7 GB
/// - **Total: ~1.7 GB** — acceptable for server workloads.
///
/// An optional `capacity_limit` can be set to prevent unbounded growth.
pub struct MappingStore {
    /// `category → original → (sanitized, insertion_index)`
    ///
    /// Two-level map: outer is keyed by `Category` (tiny, always in cache),
    /// inner is keyed by `ZeroizingString` (actual values). The inner map is
    /// behind an `Arc` so it can be obtained without holding the outer shard
    /// lock during inner map operations.
    forward: DashMap<Category, Arc<InnerMap>>,
    /// `category → replacements already handed out`, so two different
    /// values of one category never share a replacement. Replacements are
    /// not secret, so these need no zeroizing.
    taken: DashMap<Category, Arc<DashSet<CompactString>>>,
    /// Unrecorded mappings from [`MappingStore::get_or_insert_unrecorded`]:
    /// weak-signal values that are replaced consistently but never seeded,
    /// iterated or persisted. Their replacements are in `taken` too.
    unrecorded: DashMap<Category, Arc<DashMap<ZeroizingString, CompactString>>>,
    /// Replacement generator (HMAC deterministic or CSPRNG random).
    generator: Arc<dyn ReplacementGenerator>,
    /// Current number of mappings (atomic for lock-free reads).
    len: AtomicUsize,
    /// Optional upper bound on the number of mappings.
    capacity_limit: Option<usize>,
    /// Optional allowlist — matched values pass through unchanged and are
    /// not recorded in the forward map.
    allowlist: Option<Arc<AllowlistMatcher>>,
}

// ---------------------------------------------------------------------------
// MappedValues — the values one pass mapped
// ---------------------------------------------------------------------------

/// The distinct `(category, original)` values a piece of work mapped through
/// a [`MappingStore`], collected with [`record_mapped`].
///
/// A structured pass seeds exactly these as literal patterns for the rest of
/// its content. Taking "everything the store gained since the pass began"
/// instead would also pick up values other threads were adding at the same
/// moment, so the output would depend on scheduling and thread count.
///
/// Originals are zeroized on drop and never printed by `Debug`.
#[derive(Default)]
pub struct MappedValues(HashMap<Category, HashSet<ZeroizingString>>);

impl std::fmt::Debug for MappedValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MappedValues(<{} values redacted>)", self.len())
    }
}

impl MappedValues {
    /// Every value in `store`, for callers that seed the whole store.
    #[must_use]
    pub fn whole_store(store: &MappingStore) -> Self {
        let mut out = Self::default();
        for (category, original, _) in store.iter() {
            out.insert(&category, original.as_str());
        }
        out
    }

    /// Number of distinct values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.values().map(HashSet::len).sum()
    }

    /// Whether no value was recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The values, sorted by category then value, so anything built from
    /// them is the same on every run.
    #[must_use]
    pub fn sorted(&self) -> Vec<(&Category, &str)> {
        let mut v: Vec<(&Category, &str)> = self
            .0
            .iter()
            .flat_map(|(c, set)| set.iter().map(move |s| (c, s.0.as_str())))
            .collect();
        v.sort_by(|a, b| (a.0.to_string(), a.1).cmp(&(b.0.to_string(), b.1)));
        v
    }

    fn insert(&mut self, category: &Category, original: &str) {
        let set = match self.0.get_mut(category) {
            Some(set) => set,
            None => self.0.entry(category.clone()).or_default(),
        };
        if !set.contains(original) {
            set.insert(ZeroizingString(original.to_owned()));
        }
    }

    fn merge_from(&mut self, other: &MappedValues) {
        for (category, set) in &other.0 {
            for v in set {
                self.insert(category, &v.0);
            }
        }
    }
}

thread_local! {
    static RECORDER: RefCell<Option<MappedValues>> = const { RefCell::new(None) };
}

/// Record a value mapped on this thread, if [`record_mapped`] is active.
fn note_mapped(category: &Category, original: &str) {
    RECORDER.with(|r| {
        if let Some(rec) = r.borrow_mut().as_mut() {
            rec.insert(category, original);
        }
    });
}

/// Run `f` and return its result with every value it mapped through any
/// [`MappingStore`] on this thread: [`MappingStore::get_or_insert`] calls
/// that returned a replacement (new or existing) and
/// [`MappingStore::register_alias`] calls. Allowlisted values and redaction
/// masks, which pass through unmapped, are not included.
///
/// Nested calls each see only their own values; the outer call sees the
/// inner values too.
pub fn record_mapped<T>(f: impl FnOnce() -> T) -> (T, MappedValues) {
    /// Puts the outer recorder back when dropped, also if `f` panics.
    struct Restore {
        outer: Option<MappedValues>,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            let outer = self.outer.take();
            RECORDER.with(|r| *r.borrow_mut() = outer);
        }
    }
    let mut restore = Restore {
        outer: RECORDER.with(|r| r.replace(Some(MappedValues::default()))),
    };
    let out = f();
    let mine = RECORDER.with(|r| r.replace(None)).unwrap_or_default();
    if let Some(o) = restore.outer.as_mut() {
        o.merge_from(&mine);
    }
    drop(restore);
    (out, mine)
}

impl MappingStore {
    // ---------------- Construction ----------------

    /// Create a new, empty mapping store.
    ///
    /// # Arguments
    ///
    /// - `generator` — replacement strategy (HMAC or random).
    /// - `capacity_limit` — optional max number of unique mappings.
    #[must_use]
    pub fn new(generator: Arc<dyn ReplacementGenerator>, capacity_limit: Option<usize>) -> Self {
        Self {
            forward: DashMap::with_capacity(32),
            taken: DashMap::with_capacity(32),
            unrecorded: DashMap::new(),
            generator,
            len: AtomicUsize::new(0),
            capacity_limit,
            allowlist: None,
        }
    }

    /// Create a new store with an allowlist. Values matching the allowlist
    /// are returned unchanged and never recorded in the forward map.
    #[must_use]
    pub fn new_with_allowlist(
        generator: Arc<dyn ReplacementGenerator>,
        capacity_limit: Option<usize>,
        allowlist: Arc<AllowlistMatcher>,
    ) -> Self {
        Self {
            forward: DashMap::with_capacity(32),
            taken: DashMap::with_capacity(32),
            unrecorded: DashMap::new(),
            generator,
            len: AtomicUsize::new(0),
            capacity_limit,
            allowlist: Some(allowlist),
        }
    }

    /// Return the allowlist attached to this store, if any.
    pub fn allowlist(&self) -> Option<&AllowlistMatcher> {
        self.allowlist.as_deref()
    }

    // ---------------- Core API ----------------

    /// Get or create the sanitized replacement for `(category, original)`.
    ///
    /// This is the primary API for one-way sanitization.
    ///
    /// **Hot-path allocation:** When the value is already cached, this method
    /// is allocation-free. The inner `DashMap::get` accepts `&str` directly via
    /// `ZeroizingString: Borrow<str>`, so no temporary `String` is constructed.
    ///
    /// **Thread-safety:** Uses `DashMap::entry()` which holds a shard-level
    /// lock only for the duration of the insert closure. The generator is
    /// called inside the lock, but generation is fast (one HMAC or one RNG
    /// call). Capacity enforcement uses `compare_exchange` to prevent
    /// TOCTOU over-insertion.
    ///
    /// **Per-run consistency:** Once a value is mapped, all subsequent
    /// lookups return the same sanitized value (first-writer-wins).
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::CapacityExceeded`] if the store has
    /// reached its configured capacity limit.
    pub fn get_or_insert(&self, category: &Category, original: &str) -> Result<CompactString> {
        // A value that is already a redaction mask (`******`, `••••`) carries
        // no information: replacing it with a realistic-looking token makes
        // upstream masking look like a leaked secret, and recording it would
        // persist the mask as a literal that poisons every future run. Pass
        // it through unrecorded, like an allowlisted value.
        if is_redaction_mask(original) {
            return Ok(CompactString::new(original));
        }

        // Allowlist check: return the original value unchanged without recording it.
        if let Some(al) = &self.allowlist {
            if al.is_allowed(original) {
                return Ok(CompactString::new(original));
            }
        }
        note_mapped(category, original);

        // Fast path: already mapped — zero allocation.
        // `inner.get(original)` accepts `&str` via `ZeroizingString: Borrow<str>`.
        // Clone the Arc while we already hold the outer shard reference so the
        // slow path below never needs to acquire the outer shard a second time.
        let inner: Arc<InnerMap> = match self.forward.get(category) {
            Some(outer) => {
                if let Some(existing) = outer.value().get(original) {
                    return Ok(existing.value().0.clone());
                }
                outer.value().clone()
            }
            None => self
                .forward
                .entry(category.clone())
                .or_insert_with(|| Arc::new(DashMap::new()))
                .value()
                .clone(),
        };

        let shared = self.opaque_shared(category, original);

        if let Some(limit) = self.capacity_limit {
            // Atomically reserve a capacity slot *before* generating the value.
            // This eliminates the TOCTOU race where multiple threads pass the
            // capacity check and all insert.
            //
            // insertion_index is set to `current` (the pre-increment value) from
            // the successful CAS — not from a separate load after the loop, which
            // could observe a higher count from a concurrent inserter and assign
            // the wrong monotonic position to this entry.
            let insertion_index;
            loop {
                let current = self.len.load(Ordering::Acquire);
                if current >= limit {
                    // One more chance: key may have been inserted by another thread.
                    if let Some(existing) = inner.get(original) {
                        return Ok(existing.value().0.clone());
                    }
                    return Err(SanitizeError::CapacityExceeded { current, limit });
                }
                if self
                    .len
                    .compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    insertion_index = current;
                    break;
                }
                // CAS failed → another thread incremented; retry.
            }

            // Slot reserved — generate and insert (first-writer-wins).
            let mut was_inserted = false;
            let result = inner
                .entry(ZeroizingString(original.to_owned()))
                .or_insert_with(|| {
                    was_inserted = true;
                    (
                        self.adopt_or_claim(category, original, shared),
                        insertion_index,
                    )
                })
                .value()
                .0
                .clone();

            if !was_inserted {
                // Another thread inserted first — release our reserved slot.
                self.len.fetch_sub(1, Ordering::Release);
            }

            Ok(result)
        } else {
            // No capacity limit — generate inside the entry lock so only the
            // first writer calls the generator (first-writer-wins semantics).
            let result = inner
                .entry(ZeroizingString(original.to_owned()))
                .or_insert_with(|| {
                    let insertion_index = self.len.fetch_add(1, Ordering::AcqRel);
                    (
                        self.adopt_or_claim(category, original, shared),
                        insertion_index,
                    )
                })
                .value()
                .0
                .clone();

            Ok(result)
        }
    }

    /// Map `original` like [`Self::get_or_insert`], but without recording it:
    /// the value never appears in [`Self::iter`], [`Self::iter_since`],
    /// [`record_mapped`] or [`Self::len`], so it is not seeded as a literal
    /// or written back. For weak signals, such as a bare URL path segment
    /// that may be a group name or a scanner probe (`/config`), which should
    /// be replaced where found but must not rewrite the word everywhere.
    ///
    /// A value already mapped normally keeps that replacement. If it is
    /// mapped normally later, it takes over this replacement, so the two
    /// stay consistent.
    ///
    /// # Errors
    ///
    /// None at present; returns `Result` like [`Self::get_or_insert`].
    pub fn get_or_insert_unrecorded(
        &self,
        category: &Category,
        original: &str,
    ) -> Result<CompactString> {
        if is_redaction_mask(original) {
            return Ok(CompactString::new(original));
        }
        if let Some(al) = &self.allowlist {
            if al.is_allowed(original) {
                return Ok(CompactString::new(original));
            }
        }
        if let Some(existing) = self.forward_lookup(category, original) {
            return Ok(existing);
        }
        let map = match self.unrecorded.get(category) {
            Some(m) => Arc::clone(m.value()),
            None => Arc::clone(
                self.unrecorded
                    .entry(category.clone())
                    .or_insert_with(|| Arc::new(DashMap::new()))
                    .value(),
            ),
        };
        if let Some(existing) = map.get(original) {
            return Ok(existing.value().clone());
        }
        let replacement = map
            .entry(ZeroizingString(original.to_owned()))
            .or_insert_with(|| self.claim_replacement(category, original))
            .value()
            .clone();
        Ok(replacement)
    }

    /// The replacement for a value being recorded: the one an unrecorded
    /// mapping already gave it, else `shared` (see
    /// [`Self::opaque_shared`]), else a newly claimed one.
    fn adopt_or_claim(
        &self,
        category: &Category,
        original: &str,
        shared: Option<CompactString>,
    ) -> CompactString {
        if let Some(map) = self.unrecorded.get(category) {
            if let Some(existing) = map.value().get(original) {
                return existing.value().clone();
            }
        }
        if let Some(replacement) = shared {
            self.taken_set(category).insert(replacement.clone());
            return replacement;
        }
        self.claim_replacement(category, original)
    }

    /// For an opaque value ([`Category::is_opaque`]), the replacement it
    /// already has under another opaque category, so one secret found under
    /// two labels (a `password` field and a `password=` pattern) gets one
    /// token. A deterministic generator derives the same token for both
    /// anyway; this makes random mode agree. Looked up before the caller
    /// takes an entry lock: holding one while reading another category's
    /// map could deadlock against a thread doing the reverse.
    fn opaque_shared(&self, category: &Category, original: &str) -> Option<CompactString> {
        if !category.is_opaque() {
            return None;
        }
        let maps: Vec<Arc<InnerMap>> = self
            .forward
            .iter()
            .filter(|e| e.key() != category && e.key().is_opaque())
            .map(|e| Arc::clone(e.value()))
            .collect();
        maps.iter()
            .find_map(|m| m.get(original).map(|e| e.value().0.clone()))
    }

    /// Generate a replacement for `original` that no other value of
    /// `category` holds, and record it as taken.
    ///
    /// Asks the generator for successive attempts until a candidate is free
    /// (see [`ReplacementGenerator::generate_attempt`]). The first attempt is
    /// the ordinary replacement, so output only changes for values that
    /// would otherwise collide. Claiming is one atomic set insert, so two
    /// threads can never both take the same candidate.
    fn claim_replacement(&self, category: &Category, original: &str) -> CompactString {
        /// Far past what the built-in generators need (their widened tokens
        /// carry 64 bits); only a degenerate custom generator gets here.
        const MAX_ATTEMPTS: u32 = 64;
        let taken = self.taken_set(category);
        let mut candidate = CompactString::default();
        for attempt in 0..=MAX_ATTEMPTS {
            candidate =
                CompactString::new(self.generator.generate_attempt(category, original, attempt));
            if taken.insert(candidate.clone()) {
                return candidate;
            }
        }
        // Every attempt clashed: keep the last candidate rather than fail
        // the run. Unreachable with the built-in generators.
        candidate
    }

    fn taken_set(&self, category: &Category) -> Arc<DashSet<CompactString>> {
        if let Some(set) = self.taken.get(category) {
            return Arc::clone(set.value());
        }
        Arc::clone(
            self.taken
                .entry(category.clone())
                .or_insert_with(|| Arc::new(DashSet::new()))
                .value(),
        )
    }

    /// Whether `value` is a replacement this store has handed out, in any
    /// category. The scanner uses this to leave a key-value match alone
    /// when the structured pass has already replaced its value.
    #[must_use]
    pub fn is_replacement(&self, value: &str) -> bool {
        self.taken.iter().any(|set| set.value().contains(value))
    }

    /// Look up an existing forward mapping without creating one.
    #[must_use]
    pub fn forward_lookup(&self, category: &Category, original: &str) -> Option<CompactString> {
        let inner = self.forward.get(category)?;
        inner.value().get(original).map(|r| r.value().0.clone())
    }

    /// Register `alias` as an additional original that maps to the **same**
    /// `sanitized` replacement under `category`.
    ///
    /// Structured processors use this to record the *source-escaped* form of a
    /// discovered value — e.g. the JSON value `a"b` appears in the raw bytes as
    /// `a\"b`. The format-preserving scanner matches against raw input bytes, so
    /// without the alias the escaped occurrence would not be redacted. Aliasing
    /// (rather than a fresh mapping) keeps the escaped occurrence consistent with
    /// the parsed value's token.
    ///
    /// First-writer-wins: an existing mapping for `alias` is left unchanged.
    /// Allowlisted or empty aliases are ignored. Like [`Self::get_or_insert`],
    /// the new entry participates in [`Self::iter_since`].
    pub fn register_alias(&self, category: &Category, alias: &str, sanitized: &str) {
        if alias.is_empty() {
            return;
        }
        if let Some(al) = &self.allowlist {
            if al.is_allowed(alias) {
                return;
            }
        }
        note_mapped(category, alias);
        let inner: Arc<InnerMap> = match self.forward.get(category) {
            Some(outer) => outer.value().clone(),
            None => self
                .forward
                .entry(category.clone())
                .or_insert_with(|| Arc::new(DashMap::new()))
                .value()
                .clone(),
        };
        inner
            .entry(ZeroizingString(alias.to_owned()))
            .or_insert_with(|| {
                let insertion_index = self.len.fetch_add(1, Ordering::AcqRel);
                (CompactString::new(sanitized), insertion_index)
            });
    }

    // ---------------- Metrics ----------------

    /// Number of unique mappings in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove all mappings, zeroizing the original plaintexts.
    ///
    /// Takes `&self` so it is usable on a shared `Arc<MappingStore>`. Only
    /// call this after all concurrent readers and writers have finished —
    /// `DashMap::clear` acquires shard locks one at a time, so a concurrent
    /// `get_or_insert` racing with `clear` will observe a partially-cleared
    /// store.
    pub fn clear(&self) {
        // DashMap::clear() acquires each shard lock in turn and drops all
        // entries, triggering ZeroizingString::drop for every key. Cloned
        // Arc<InnerMap> refs held by concurrent threads survive until their
        // last clone drops, but clear() is intended for post-run teardown
        // only, so no concurrent access should be in flight.
        self.forward.clear();
        self.taken.clear();
        self.unrecorded.clear();
        self.len.store(0, Ordering::Release);
    }

    // ---------------- Snapshot / diff (for format-preserving pass) ----------------

    /// Snapshot the current insertion count.
    ///
    /// Returns a [`StoreSnapshot`] that can be passed to [`Self::iter_since`] to
    /// iterate only the entries added *after* this point — useful for
    /// finding which mappings a structured processor pass discovered without
    /// building a full `HashSet` of all existing keys.
    ///
    /// O(1), no allocation.
    #[must_use]
    pub fn snapshot(&self) -> StoreSnapshot {
        StoreSnapshot(self.len.load(Ordering::Acquire))
    }

    /// Iterate over entries added at or after the given snapshot.
    ///
    /// `since` is the value returned by a previous call to [`Self::snapshot`].
    /// Entries whose insertion index is ≥ `since` are yielded; older entries
    /// are skipped. Still O(n) in total store size, but avoids allocating a
    /// `HashSet` of all prior keys. Use [`StoreSnapshot::start`] to iterate
    /// all entries.
    ///
    /// Implementation note: the inner `.collect::<Vec<_>>()` inside the
    /// `flat_map` is required to release the DashMap shard lock before
    /// yielding items — it allocates one `Vec` per category shard visited.
    pub fn iter_since(
        &self,
        since: StoreSnapshot,
    ) -> impl Iterator<Item = (Category, CompactString, CompactString)> + '_ {
        self.forward.iter().flat_map(move |outer| {
            let cat = outer.key().clone();
            outer
                .value()
                .iter()
                .filter_map(move |inner| {
                    let (sanitized, idx) = inner.value();
                    if *idx >= since.0 {
                        Some((
                            cat.clone(),
                            CompactString::new(inner.key().0.as_str()),
                            sanitized.clone(),
                        ))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
    }

    // ---------------- Iteration (for external use) ----------------

    /// Iterate over all mappings. Yields `(category, original, sanitized)`.
    ///
    /// Note: iteration over `DashMap` is not snapshot-consistent if concurrent
    /// inserts are happening. Call this after all workers have finished.
    ///
    /// Implementation note: allocates one `Vec` per category shard to release
    /// the DashMap shard lock between categories.
    pub fn iter(&self) -> impl Iterator<Item = (Category, CompactString, CompactString)> + '_ {
        self.forward.iter().flat_map(|outer| {
            let cat = outer.key().clone();
            outer
                .value()
                .iter()
                .map(move |inner| {
                    (
                        cat.clone(),
                        CompactString::new(inner.key().0.as_str()),
                        inner.value().0.clone(),
                    )
                })
                .collect::<Vec<_>>()
        })
    }
}

/// Zeroize original keys stored in the forward map on drop.
impl Drop for MappingStore {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Compile-time assertion that a type is `Send + Sync`.
macro_rules! static_assertions_send_sync {
    ($t:ty) => {
        const _: fn() = || {
            fn assert_send<T: Send>() {}
            fn assert_sync<T: Sync>() {}
            assert_send::<$t>();
            assert_sync::<$t>();
        };
    };
}

static_assertions_send_sync!(MappingStore);

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{HmacGenerator, RandomGenerator};
    use std::sync::Arc;

    fn hmac_store(limit: Option<usize>) -> MappingStore {
        let gen = Arc::new(HmacGenerator::new([42u8; 32]));
        MappingStore::new(gen, limit)
    }

    fn random_store() -> MappingStore {
        let gen = Arc::new(RandomGenerator::new());
        MappingStore::new(gen, None)
    }

    // --- record_mapped ---

    #[test]
    fn record_mapped_sees_only_this_threads_values() {
        let store = Arc::new(hmac_store(None));
        store
            .get_or_insert(&Category::Email, "before@x.com")
            .unwrap();
        let ((), mapped) = record_mapped(|| {
            // Existing and new values both count; masks do not.
            store
                .get_or_insert(&Category::Email, "before@x.com")
                .unwrap();
            store.get_or_insert(&Category::Name, "alice").unwrap();
            store.get_or_insert(&Category::Name, "alice").unwrap();
            store.get_or_insert(&Category::Name, "******").unwrap();
            store.register_alias(&Category::Name, "al\\ice", "x");
            // Another thread mapping concurrently is not this pass's value.
            let other = Arc::clone(&store);
            std::thread::spawn(move || other.get_or_insert(&Category::Name, "bob").unwrap())
                .join()
                .unwrap();
        });
        let got: Vec<(String, &str)> = mapped
            .sorted()
            .into_iter()
            .map(|(c, v)| (c.to_string(), v))
            .collect();
        assert_eq!(
            got,
            vec![
                ("email".to_string(), "before@x.com"),
                ("name".to_string(), "al\\ice"),
                ("name".to_string(), "alice"),
            ]
        );
    }

    #[test]
    fn record_mapped_nests() {
        let store = hmac_store(None);
        let ((), outer) = record_mapped(|| {
            store.get_or_insert(&Category::Name, "outer").unwrap();
            let ((), inner) = record_mapped(|| {
                store.get_or_insert(&Category::Name, "inner").unwrap();
            });
            assert_eq!(inner.len(), 1);
        });
        assert_eq!(outer.len(), 2);
        // Nothing records outside a call.
        store.get_or_insert(&Category::Name, "later").unwrap();
    }

    // --- Redaction-mask passthrough ---

    #[test]
    fn redaction_masks_pass_through_unrecorded() {
        // Regression (GitLab SOS eval): a log line `password: ******` matched
        // by a kv pattern must keep its mask — replacing it fakes a leak, and
        // recording it poisons future runs via the secrets-file write-back.
        let store = hmac_store(None);
        for mask in ["***", "******", "••••••", "######"] {
            let out = store
                .get_or_insert(&Category::Custom("password".into()), mask)
                .unwrap();
            assert_eq!(out.as_str(), mask, "mask must pass through unchanged");
        }
        assert_eq!(store.len(), 0, "masks must not be recorded");
    }

    #[test]
    fn near_masks_are_still_replaced() {
        // Mixed or short runs are not masks: real values must still map.
        let store = hmac_store(None);
        for value in ["**", "*secret*", "#x#x#x", "a*****"] {
            let out = store
                .get_or_insert(&Category::Custom("password".into()), value)
                .unwrap();
            assert_ne!(out.as_str(), value, "'{value}' must be replaced");
        }
    }

    // --- Basic operations ---

    #[test]
    fn insert_and_lookup() {
        let store = hmac_store(None);
        let s1 = store
            .get_or_insert(&Category::Email, "alice@corp.com")
            .unwrap();
        assert_ne!(s1.len(), 0);
        assert!(s1.contains("@corp.com"), "domain must be preserved");
        assert_eq!(s1.len(), "alice@corp.com".len(), "length must be preserved");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn same_input_same_output() {
        let store = hmac_store(None);
        let s1 = store
            .get_or_insert(&Category::Email, "alice@corp.com")
            .unwrap();
        let s2 = store
            .get_or_insert(&Category::Email, "alice@corp.com")
            .unwrap();
        assert_eq!(s1, s2, "repeated insert must return cached value");
        assert_eq!(store.len(), 1, "no duplicate entry");
    }

    #[test]
    fn different_inputs_different_outputs() {
        let store = hmac_store(None);
        let s1 = store
            .get_or_insert(&Category::Email, "alice@corp.com")
            .unwrap();
        let s2 = store
            .get_or_insert(&Category::Email, "bob@corp.com")
            .unwrap();
        assert_ne!(s1, s2);
        assert_eq!(store.len(), 2);
    }

    /// A generator whose attempt-0 output is the same for every value.
    struct ConstantGenerator;
    impl ReplacementGenerator for ConstantGenerator {
        fn generate(&self, _category: &Category, _original: &str) -> String {
            "3".to_string()
        }
    }

    #[test]
    fn colliding_replacements_are_disambiguated() {
        // Uses the trait's default attempts: "3", then "3-1", "3-2", ...
        let store = MappingStore::new(Arc::new(ConstantGenerator), None);
        let a = store.get_or_insert(&Category::Phone, "{").unwrap();
        let b = store.get_or_insert(&Category::Phone, "\"").unwrap();
        let c = store.get_or_insert(&Category::Phone, "x").unwrap();
        assert_eq!(a, "3", "the first value keeps the ordinary replacement");
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
        // Lookups stay consistent after disambiguation.
        assert_eq!(store.get_or_insert(&Category::Phone, "\"").unwrap(), b);
    }

    #[test]
    fn same_replacement_allowed_across_categories() {
        // Uniqueness is per category; other categories are domain-separated.
        let store = MappingStore::new(Arc::new(ConstantGenerator), None);
        let a = store.get_or_insert(&Category::Phone, "one").unwrap();
        let b = store.get_or_insert(&Category::Email, "two").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn colliding_replacements_disambiguated_under_capacity_limit() {
        let store = MappingStore::new(Arc::new(ConstantGenerator), Some(10));
        let a = store.get_or_insert(&Category::Phone, "a").unwrap();
        let b = store.get_or_insert(&Category::Phone, "b").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn short_values_never_share_a_replacement() {
        // Every one-character value of a category: same-length outputs run
        // out (16 hex characters for non-digits), so later ones widen.
        let store = hmac_store(None);
        let mut seen = std::collections::HashSet::new();
        for b in 0x21u8..0x7f {
            let v = (b as char).to_string();
            let out = store.get_or_insert(&Category::Phone, &v).unwrap();
            assert!(seen.insert(out.clone()), "duplicate replacement {out}");
        }
    }

    #[test]
    fn deterministic_short_values_do_not_depend_on_insertion_order() {
        // One-character values all clash at the same length; under `-d`
        // their replacements must not depend on which one the store saw
        // first (parallel runs see them in varying order).
        let values: Vec<String> = (0x21u8..0x7f).map(|b| (b as char).to_string()).collect();
        let forward = hmac_store(None);
        let reverse = hmac_store(None);
        let a: Vec<_> = values
            .iter()
            .map(|v| forward.get_or_insert(&Category::Phone, v).unwrap())
            .collect();
        let mut b: Vec<_> = values
            .iter()
            .rev()
            .map(|v| reverse.get_or_insert(&Category::Phone, v).unwrap())
            .collect();
        b.reverse();
        assert_eq!(a, b);
    }

    #[test]
    fn different_categories_different_outputs() {
        let store = hmac_store(None);
        let s1 = store.get_or_insert(&Category::Email, "test").unwrap();
        let s2 = store.get_or_insert(&Category::Name, "test").unwrap();
        assert_ne!(s1, s2);
    }

    #[test]
    fn forward_lookup_works() {
        let store = hmac_store(None);
        let sanitized = store.get_or_insert(&Category::IpV4, "192.168.1.1").unwrap();
        let found = store.forward_lookup(&Category::IpV4, "192.168.1.1");
        assert_eq!(found, Some(sanitized));
    }

    #[test]
    fn forward_lookup_missing() {
        let store = hmac_store(None);
        assert!(store.forward_lookup(&Category::Email, "nope").is_none());
    }

    // --- Capacity limit ---

    #[test]
    fn capacity_limit_enforced() {
        let store = hmac_store(Some(2));
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        store.get_or_insert(&Category::Email, "b@b.com").unwrap();
        let result = store.get_or_insert(&Category::Email, "c@c.com");
        assert!(result.is_err());
        match result.unwrap_err() {
            SanitizeError::CapacityExceeded {
                current: 2,
                limit: 2,
            } => {}
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn capacity_limit_allows_duplicate() {
        let store = hmac_store(Some(1));
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        // Re-inserting same value should succeed (fast path).
        let s2 = store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        assert_ne!(s2.len(), 0);
    }

    // --- Random generator within store ---

    #[test]
    fn random_store_caches() {
        let store = random_store();
        let s1 = store
            .get_or_insert(&Category::Email, "alice@corp.com")
            .unwrap();
        let s2 = store
            .get_or_insert(&Category::Email, "alice@corp.com")
            .unwrap();
        assert_eq!(s1, s2, "random store must still cache the first result");
    }

    // --- Iteration ---

    #[test]
    fn iter_yields_all_mappings() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        store.get_or_insert(&Category::IpV4, "1.2.3.4").unwrap();
        let collected: Vec<_> = store.iter().collect();
        assert_eq!(collected.len(), 2);
    }

    // --- Concurrent inserts (basic smoke test) ---

    #[test]
    fn concurrent_inserts_no_panic() {
        use std::sync::Arc;
        use std::thread;

        let gen = Arc::new(HmacGenerator::new([99u8; 32]));
        let store = Arc::new(MappingStore::new(gen, None));

        let mut handles = vec![];
        for t in 0..8 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                for i in 0..1000 {
                    let val = format!("thread{}-val{}", t, i);
                    store.get_or_insert(&Category::Email, &val).unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(store.len(), 8000);
    }

    #[test]
    fn concurrent_inserts_same_key_idempotent() {
        use std::sync::Arc;
        use std::thread;

        let gen = Arc::new(HmacGenerator::new([7u8; 32]));
        let store = Arc::new(MappingStore::new(gen, None));

        let mut handles = vec![];
        for _ in 0..8 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                let mut results = Vec::new();
                for i in 0..100 {
                    let val = format!("shared-{}", i);
                    let r = store.get_or_insert(&Category::Email, &val).unwrap();
                    results.push((val, r));
                }
                results
            }));
        }

        let mut all_results: Vec<Vec<(String, CompactString)>> = vec![];
        for h in handles {
            all_results.push(h.join().unwrap());
        }

        // All threads must agree on every mapping.
        assert_eq!(store.len(), 100);
        for i in 0..100 {
            let val = format!("shared-{}", i);
            let expected = store.forward_lookup(&Category::Email, &val).unwrap();
            for thread_results in &all_results {
                let (_, got) = &thread_results[i];
                assert_eq!(
                    got, &expected,
                    "all threads must see the same mapping for {}",
                    val
                );
            }
        }
    }

    // --- is_empty / clear ---

    #[test]
    fn is_empty_on_new_store() {
        let store = hmac_store(None);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn is_empty_false_after_insert() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        assert_ne!(store.len(), 0);
    }

    #[test]
    fn clear_via_arc_shares_state() {
        // The primary motivation for clear(&self) over clear(&mut self) is
        // usability on Arc<MappingStore>. Verify that calling clear through a
        // second Arc handle empties the store seen by the first handle.
        let store = Arc::new(hmac_store(None));
        let clone = Arc::clone(&store);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        assert_eq!(store.len(), 1);
        clone.clear();
        assert_eq!(store.len(), 0, "clear via Arc must empty the shared store");
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn clear_resets_store() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        store.get_or_insert(&Category::IpV4, "1.2.3.4").unwrap();
        assert_eq!(store.len(), 2);
        store.clear();
        assert_eq!(store.len(), 0);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn clear_then_reinsert_works() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        store.clear();
        let result = store.get_or_insert(&Category::Email, "a@a.com");
        assert!(result.is_ok());
        assert_eq!(store.len(), 1);
    }

    // --- snapshot / iter_since ---

    #[test]
    fn snapshot_and_iter_since_yields_only_new() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "old@a.com").unwrap();
        let snap = store.snapshot();
        store.get_or_insert(&Category::IpV4, "1.2.3.4").unwrap();
        store.get_or_insert(&Category::Name, "Alice").unwrap();

        let new_entries: Vec<_> = store.iter_since(snap).collect();
        assert_eq!(new_entries.len(), 2);
        // None of the new entries should be the pre-snapshot email.
        assert!(!new_entries
            .iter()
            .any(|(cat, orig, _)| { *cat == Category::Email && orig.as_str() == "old@a.com" }));
    }

    #[test]
    fn snapshot_default_and_start_are_equivalent() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        store.get_or_insert(&Category::IpV4, "1.2.3.4").unwrap();
        let via_start: Vec<_> = store.iter_since(StoreSnapshot::start()).collect();
        let via_default: Vec<_> = store.iter_since(StoreSnapshot::default()).collect();
        assert_eq!(
            via_start.len(),
            via_default.len(),
            "default() must yield identical results to start()"
        );
    }

    #[test]
    fn iter_since_zero_yields_all() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        store.get_or_insert(&Category::IpV4, "1.2.3.4").unwrap();
        let all: Vec<_> = store.iter_since(StoreSnapshot::start()).collect();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn iter_since_at_end_yields_nothing() {
        let store = hmac_store(None);
        store.get_or_insert(&Category::Email, "a@a.com").unwrap();
        let snap = store.snapshot();
        let new: Vec<_> = store.iter_since(snap).collect();
        assert_eq!(new.len(), 0);
    }

    // --- new_with_allowlist ---

    #[test]
    fn allowlist_passes_value_through_unchanged() {
        use crate::allowlist::AllowlistMatcher;
        let matcher =
            AllowlistMatcher::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).matcher;
        let gen = Arc::new(HmacGenerator::new([42u8; 32]));
        let store = MappingStore::new_with_allowlist(gen, None, Arc::new(matcher));

        assert!(store.allowlist().is_some());

        // Allowlisted value must be returned verbatim.
        let result = store
            .get_or_insert(&Category::Hostname, "localhost")
            .unwrap();
        assert_eq!(result.as_str(), "localhost");
    }

    #[test]
    fn allowlist_still_replaces_non_listed() {
        use crate::allowlist::AllowlistMatcher;
        let matcher = AllowlistMatcher::new(vec!["localhost".to_string()]).matcher;
        let gen = Arc::new(HmacGenerator::new([42u8; 32]));
        let store = MappingStore::new_with_allowlist(gen, None, Arc::new(matcher));

        let result = store
            .get_or_insert(&Category::Hostname, "prod.corp.com")
            .unwrap();
        assert_ne!(result.as_str(), "prod.corp.com");
    }

    #[test]
    fn one_opaque_secret_gets_one_token_across_labels() {
        for store in [
            MappingStore::new(Arc::new(RandomGenerator::new()), None),
            MappingStore::new(Arc::new(HmacGenerator::new([7u8; 32])), None),
        ] {
            let pw = Category::Custom("password".into());
            let a = store.get_or_insert(&pw, "Hunter2Hunter2xx").unwrap();
            let b = store
                .get_or_insert(&Category::AuthToken, "Hunter2Hunter2xx")
                .unwrap();
            let c = store
                .get_or_insert(&Category::Custom("credential".into()), "Hunter2Hunter2xx")
                .unwrap();
            assert_eq!(a, b);
            assert_eq!(a, c);
            // Format-bearing categories stay separate.
            let host = store
                .get_or_insert(&Category::Hostname, "Hunter2Hunter2xx")
                .unwrap();
            assert_ne!(a, host);
        }
    }
}
