//! Structured processors for format-aware sanitization.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────┐     ┌───────────────────┐     ┌──────────────────┐
//! │  Input bytes     │ ──▶ │ ProcessorRegistry  │ ──▶ │  Output bytes    │
//! │  (file content)  │     │ (profile matching) │     │  (sanitized)     │
//! └──────────────────┘     └────────┬───────────┘     └──────────────────┘
//!                                   │
//!                          ┌────────▼────────┐
//!                          │ dyn Processor    │
//!                          │                  │
//!                          │  KeyValue        │ ← gitlab.rb-style
//!                          │  JsonProcessor   │ ← JSON files
//!                          │  YamlProcessor   │ ← YAML files
//!                          │  XmlProcessor    │ ← XML files
//!                          │  CsvProcessor    │ ← CSV/TSV files
//!                          └────────┬────────┘
//!                                   │
//!                          ┌────────▼────────┐
//!                          │  MappingStore    │
//!                          │  (one-way dedup) │
//!                          └─────────────────┘
//! ```
//!
//! # File-Type Profiles
//!
//! A [`FileTypeProfile`] specifies which processor to use and what
//! fields/keys to sanitize. Users provide profiles to control which
//! parts of a structured file are replaced. If no profile matches,
//! the caller falls back to the streaming scanner.
//!
//! # Extensibility
//!
//! Implement the [`Processor`] trait and register it with the
//! [`ProcessorRegistry`]. The registry matches profiles to processors
//! by name and dispatches processing.

#[cfg(feature = "archive")]
pub mod archive;
pub mod columns;
pub mod command_output;
#[cfg(feature = "structured")]
pub mod csv_proc;
pub mod env_proc;
pub mod ini_proc;
pub mod json_proc;
pub mod jsonl_proc;
pub mod key_value;
pub(crate) mod limits;
pub mod log_line;
pub(crate) mod path_entities;
pub mod profile;
pub mod registry;
pub mod toml_proc;
#[cfg(feature = "structured")]
pub mod xml_proc;
pub mod yaml_proc;

// Re-export core types.
pub use profile::{
    FieldNameSignal, FieldRule, FileTypeProfile, SiblingPredicate, DEFAULT_FIELD_SIGNAL_THRESHOLD,
};
pub use registry::ProcessorRegistry;

use crate::category::Category;
use crate::error::{Result, SanitizeError};
use crate::store::MappingStore;
use std::io;

// ---------------------------------------------------------------------------
// Processor trait
// ---------------------------------------------------------------------------

/// A structured processor that can sanitize a specific file format while
/// preserving its structure and formatting as much as possible.
///
/// Processors are **stateless** — all mutable state lives in the
/// [`MappingStore`] they receive. This makes processors `Send + Sync`
/// and reusable across files.
///
/// # Contract
///
/// - `name()` must return a unique, lowercase identifier (e.g. `"json"`).
/// - `can_handle()` is a fast heuristic check; it may inspect a few
///   bytes or the file extension but should not fully parse.
/// - `process()` performs the full structured sanitization. It should
///   preserve formatting/whitespace where possible and only replace
///   values in fields matched by the profile's [`FieldRule`]s.
/// - Replacements are **one-way** via the `MappingStore` — no reverse
///   mapping is produced.
///
/// # Stability
///
/// This trait is open for third-party implementations. New methods will
/// always ship with default implementations (as `process_to_edits` and
/// `process_stream` already do), so implementing it today remains
/// forward-compatible.
pub trait Processor: Send + Sync {
    /// Unique name for this processor (e.g. `"json"`, `"yaml"`, `"key_value"`).
    fn name(&self) -> &'static str;

    /// Quick heuristic: can this processor handle the given content?
    ///
    /// Implementations may check magic bytes, file extension hints in
    /// the profile, or the first few bytes of content. This is called
    /// before `process()` and should be fast.
    fn can_handle(&self, content: &[u8], profile: &FileTypeProfile) -> bool;

    /// Process the content, replacing matched field values one-way.
    ///
    /// # Arguments
    ///
    /// - `content` — raw file bytes.
    /// - `profile` — the user-supplied profile with field rules.
    /// - `store` — the mapping store for dedup-consistent one-way replacements.
    ///
    /// # Returns
    ///
    /// The sanitized content as bytes, preserving structure/formatting
    /// where possible.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError`] if parsing or replacement generation fails.
    fn process(
        &self,
        content: &[u8],
        profile: &FileTypeProfile,
        store: &MappingStore,
    ) -> Result<Vec<u8>>;

    /// Span-based structured sanitization: return the byte-range edits to apply
    /// to the original `content` so each matched field value is replaced **in
    /// place** with its sanitized token, or `None` if this processor does not
    /// support span editing.
    ///
    /// Unlike [`process`](Self::process), which re-serializes the parsed tree
    /// (losing comments/formatting and, when matched against raw bytes, missing
    /// values that were escaped in the source), edit-based processing splices
    /// tokens directly into the source. This is both leak-free and fully
    /// format-preserving. Edits must be non-overlapping.
    ///
    /// The store is populated with `original -> token` mappings as a side
    /// effect, so the streaming scanner can also redact the same values where
    /// they appear in comments or other files.
    ///
    /// The default returns `None`; callers then fall back to `process` plus the
    /// format-preserving scanner.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError`] if parsing or replacement generation fails.
    fn process_to_edits(
        &self,
        _content: &[u8],
        _profile: &FileTypeProfile,
        _store: &MappingStore,
    ) -> Result<Option<Vec<Replacement>>> {
        Ok(None)
    }

    /// Whether this processor supports bounded-memory streaming via
    /// [`process_stream`](Self::process_stream).
    ///
    /// Processors that return `true` here are eligible for the streaming
    /// structured path in the CLI, which opens the file as a reader instead
    /// of reading it fully into memory. The default is `false`.
    fn supports_streaming(&self) -> bool {
        false
    }

    /// Process content from a reader, writing sanitized output to a writer.
    ///
    /// The default implementation reads the entire reader into memory and
    /// delegates to [`process`](Self::process). Processors that return
    /// `true` from [`supports_streaming`](Self::supports_streaming) should
    /// override this to handle data incrementally, keeping memory usage
    /// bounded regardless of input size.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError`] on read, parse,
    /// or write failure.
    fn process_stream(
        &self,
        reader: &mut dyn io::Read,
        writer: &mut dyn io::Write,
        profile: &FileTypeProfile,
        store: &MappingStore,
    ) -> Result<()> {
        let mut buf = Vec::new();
        io::Read::read_to_end(reader, &mut buf)?;
        let out = self.process(&buf, profile, store)?;
        io::Write::write_all(writer, &out)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers shared across processors
// ---------------------------------------------------------------------------

/// Validate the content size and decode it as UTF-8, returning a `&str`.
///
/// Used by the tree-based processors (JSON, YAML, TOML, JSONL) to share the
/// identical "reject if too large, then decode" preamble without copy-pasting it.
pub(crate) fn check_size_and_decode<'a>(
    content: &'a [u8],
    format: &str,
    size_limit: usize,
) -> Result<&'a str> {
    if content.len() > size_limit {
        return Err(SanitizeError::InputTooLarge {
            size: content.len(),
            limit: size_limit,
        });
    }
    std::str::from_utf8(content).map_err(|e| SanitizeError::ParseError {
        format: format.into(),
        message: format!("invalid UTF-8: {e}"),
    })
}

/// Compute the sanitized token for a matched value during span-based editing,
/// applying the same rule / field-signal / `min_length` / entropy logic as the
/// tree walk's [`replace_value`] / [`replace_by_signal`]. Returns `None` when
/// the value is not matched or is filtered out (and so left unedited).
///
/// Like the tree-walk path, this also registers the source-escaped store
/// aliases via [`register_escaped_aliases`]. The span edit replaces this
/// field's own bytes directly, but the aliases are the phase-2 cross-location
/// safety net for the same value reappearing — escaped differently — in an
/// *unmatched* field of another file (see [`register_escaped_aliases`]).
///
/// # Errors
///
/// Propagates capacity errors from the mapping store.
pub(crate) fn edit_token(
    key: &str,
    path: &str,
    value: &str,
    profile: &FileTypeProfile,
    store: &MappingStore,
) -> Result<Option<String>> {
    edit_token_with_siblings(key, path, value, profile, store, None)
}

/// [`edit_token`] with sibling context for `when_sibling` rules — the span
/// walkers call this at object end once every scalar member is known.
pub(crate) fn edit_token_with_siblings(
    key: &str,
    path: &str,
    value: &str,
    profile: &FileTypeProfile,
    store: &MappingStore,
    siblings: Option<&std::collections::HashMap<String, String>>,
) -> Result<Option<String>> {
    if let Some(rule) = find_matching_rule_with_siblings(path, profile, siblings) {
        if rule.skip {
            return Ok(None);
        }
        // Path-entity rules replace only identity segments. A value with no
        // recognised shape returns `None` and falls through to whole-value
        // category replacement below (fail closed).
        if rule.path_entities && !value.contains("://") {
            if let Some(transformed) = path_entities::scrub_gitlab_path_entities(value, store)? {
                if transformed == value {
                    return Ok(None);
                }
                // The span edit is spliced between quotes in the source —
                // escape the transformed body (paths can contain JSON-special
                // bytes).
                return Ok(Some(json_string_escape(&transformed)));
            }
        }
        if let Some(min) = rule.min_length {
            if value.len() < min {
                return Ok(None);
            }
        }
        let category = rule
            .category
            .clone()
            .unwrap_or(Category::Custom("field".into()));
        let sanitized = store.get_or_insert(&category, value)?.to_string();
        register_escaped_aliases(store, &category, value, &sanitized);
        return Ok(Some(sanitized));
    }
    if let Some(sig) = find_field_signal(key, &profile.field_name_signals) {
        if value.is_empty() || shannon_entropy(value.as_bytes()) < sig.threshold {
            return Ok(None);
        }
        let sanitized = store.get_or_insert(&sig.category, value)?.to_string();
        register_escaped_aliases(store, &sig.category, value, &sanitized);
        return Ok(Some(sanitized));
    }
    Ok(None)
}

/// Register the format-specific *escaped* representations of a discovered
/// `value` as store aliases pointing to `sanitized`, for every structured
/// format whose escaping differs from the raw value.
///
/// The span-edit path ([`Processor::process_to_edits`]) hits the exact source
/// bytes of a matched field and needs no alias. These aliases are purely the
/// **phase-2 cross-location safety net**: a value discovered in one file can
/// reappear — escaped differently — in an *unmatched* field of another file
/// (a JSON/YAML `\"`, a CSV `""`-doubled quote, an XML `&quot;`/`&lt;`). The
/// literal scanner only matches raw bytes, so without these aliases the
/// escaped occurrence would leak. No-op for values without escapable
/// characters (every variant equals the raw value).
fn register_escaped_aliases(
    store: &MappingStore,
    category: &Category,
    value: &str,
    sanitized: &str,
) {
    // XML escaping is context-dependent: only `&` and `<` must always be
    // escaped; `"` is escaped only inside double-quoted attributes, `'` only
    // inside single-quoted attributes, and `>` is usually left literal. A
    // single maximally-escaped form would miss the realistic minimal encodings,
    // so register each context's form (the dedup below drops no-op variants).
    let xml_min = value.replace('&', "&amp;").replace('<', "&lt;");
    let variants = [
        json_string_escape(value),        // JSON / JSONL / YAML double-quoted
        yaml_double_quoted_escape(value), // (YAML differs from JSON for some chars)
        toml_basic_escape(value),
        xml_min.clone(),                 // XML element text (`&`,`<` only)
        xml_min.replace('"', "&quot;"),  // XML double-quoted attribute
        xml_min.replace('\'', "&apos;"), // XML single-quoted attribute
        xml_escape(value),               // XML maximal (over-escaping writers)
        value.replace('"', "\"\""),      // CSV quote-doubling
    ];
    let mut seen: Vec<&str> = Vec::new();
    for v in &variants {
        if v != value && !seen.contains(&v.as_str()) {
            seen.push(v.as_str());
            store.register_alias(category, v, sanitized);
        }
    }

    // Dashed/underscored IPv4 forms: Kubernetes/EC2 bake IPs into pod and
    // node names (`ip-10-0-0-5.ec2.internal`, `10-0-0-5.default.pod.…`).
    // Register those spellings as aliases of the discovered dotted IP so the
    // phase-2 pass rewrites them consistently (the alias target keeps the
    // same separator shape).
    if matches!(category, Category::IpV4) && value.contains('.') {
        for sep in ['-', '_'] {
            let alias = value.replace('.', &sep.to_string());
            let target = sanitized.replace('.', &sep.to_string());
            store.register_alias(category, &alias, &target);
        }
    }
}

/// A byte-range edit on the original source: replace `content[start..end]` with
/// `value`.
///
/// Produced by span-based processors ([`Processor::process_to_edits`]) so a
/// matched field value is replaced exactly where it appears in the source,
/// leaving all surrounding bytes — quotes, comments, whitespace, key order, and
/// the precise escaping of unrelated content — byte-for-byte intact. This is
/// what makes structured sanitization both leak-free (the real bytes are hit,
/// regardless of how the value was escaped) and fully format-preserving.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Replacement {
    /// Start byte offset (inclusive) of the range to replace.
    pub start: usize,
    /// End byte offset (exclusive) of the range to replace.
    pub end: usize,
    /// Replacement text (the sanitized token, already in the form it should
    /// take in the source — e.g. including surrounding quotes for a string).
    pub value: String,
}

impl Replacement {
    /// Create a replacement of the byte range `start..end` with `value`. The
    /// struct is `#[non_exhaustive]`, so this is how custom processors build
    /// edits outside the crate.
    #[must_use]
    pub fn new(start: usize, end: usize, value: impl Into<String>) -> Self {
        Self {
            start,
            end,
            value: value.into(),
        }
    }
}

/// Apply non-overlapping byte-range `edits` to `content`, returning the edited
/// bytes. Edits are applied in ascending start order. A correct processor
/// never emits an overlapping or out-of-range edit; if one appears anyway it
/// is a processor bug, and skipping it would silently leave that match
/// unredacted in the output — so this fails instead. Callers treat the error
/// like any span-pass failure: strict mode fails the run, otherwise the file
/// falls back to the literal pass + scanner (which still redacts).
pub(crate) fn apply_edits(content: &[u8], mut edits: Vec<Replacement>) -> Result<Vec<u8>> {
    edits.sort_by_key(|e| e.start);
    let mut out = Vec::with_capacity(content.len());
    let mut pos = 0usize;
    for e in edits {
        if e.start < pos || e.end > content.len() || e.start > e.end {
            // Offsets only — never the surrounding content or edit value.
            return Err(SanitizeError::InvalidSpanEdits(format!(
                "edit span {}..{} conflicts with previous edit end {pos} \
                 (content length {})",
                e.start,
                e.end,
                content.len()
            )));
        }
        out.extend_from_slice(&content[pos..e.start]);
        out.extend_from_slice(e.value.as_bytes());
        pos = e.end;
    }
    out.extend_from_slice(&content[pos..]);
    Ok(out)
}

thread_local! {
    /// Field values replaced on this thread by [`replace_value`] and
    /// [`replace_by_signal`]; read through [`count_field_replacements`].
    static FIELD_REPLACEMENTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn note_field_replacement() {
    FIELD_REPLACEMENTS.with(|c| c.set(c.get() + 1));
}

/// Run `f` and return its result with the number of field values it
/// replaced through [`replace_value`] / [`replace_by_signal`] on this thread.
/// Nested calls each see only their own count.
pub(crate) fn count_field_replacements<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let outer = FIELD_REPLACEMENTS.with(|c| c.replace(0));
    let out = f();
    let inner = FIELD_REPLACEMENTS.with(|c| c.replace(outer));
    FIELD_REPLACEMENTS.with(|c| c.set(c.get() + inner));
    (out, inner)
}

/// Replace a value through the mapping store using a field rule's category.
///
/// Returns the original `value` unchanged when it is shorter than
/// `rule.min_length` (if set). This prevents broad glob patterns like
/// `*token*` from redacting obviously non-secret values such as `"false"`,
/// `"0"`, or `"nil"`.
pub(crate) fn replace_value(value: &str, rule: &FieldRule, store: &MappingStore) -> Result<String> {
    if rule.skip {
        return Ok(value.to_string());
    }
    // Path-entity rules replace only identity segments; full URLs (with a
    // scheme) and paths with no recognised shape fall through to whole-value
    // category replacement — the host, or the unrecognised path, is scrubbed
    // whole rather than passed through (fail closed).
    if rule.path_entities && !value.contains("://") {
        if let Some(transformed) = path_entities::scrub_gitlab_path_entities(value, store)? {
            if transformed != value {
                note_field_replacement();
            }
            return Ok(transformed);
        }
    }
    if let Some(min) = rule.min_length {
        if value.len() < min {
            return Ok(value.to_string());
        }
    }
    let category = rule
        .category
        .clone()
        .unwrap_or(Category::Custom("field".into()));
    let sanitized = store.get_or_insert(&category, value)?;
    register_escaped_aliases(store, &category, value, sanitized.as_str());
    if sanitized != value {
        note_field_replacement();
    }
    Ok(sanitized.to_string())
}

/// JSON string-body escaping (the bytes between the surrounding quotes).
fn json_string_escape(s: &str) -> String {
    match serde_json::to_string(s) {
        // `to_string` of a `&str` yields a quoted JSON string literal; the body
        // is everything between the first and last byte.
        Ok(quoted) if quoted.len() >= 2 => quoted[1..quoted.len() - 1].to_string(),
        _ => s.to_string(),
    }
}

/// TOML basic-string escaping (the body of a `"..."` string).
fn toml_basic_escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// YAML double-quoted-scalar escaping (the body of a `"..."` scalar).
fn yaml_double_quoted_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// XML text/attribute entity escaping.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Build a dot-separated key path by appending `key` to `prefix`.
///
/// Returns `key` unchanged when `prefix` is empty.
#[must_use]
pub(crate) fn build_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{}.{}", prefix, key)
    }
}

/// Check whether a single glob `pattern` matches `key_path`.
///
/// `*` is the only wildcard character. It matches any sequence of characters,
/// including empty strings and path separators (`.`, `[`, `]`).
///
/// | Pattern | Matches |
/// |---------|---------|
/// | `"*"` | anything |
/// | `"password"` | `"password"` exactly |
/// | `"*.password"` | `"password"`, `"db.password"`, `"a.b.password"` |
/// | `"db.*"` | `"db.host"`, `"db.port"`, `"db.nested.key"` |
/// | `"*password*"` | any key containing `"password"` as a substring |
/// | `"*['smtp_password']"` | `"gitlab_rails['smtp_password']"` (bracket notation) |
#[must_use]
pub(crate) fn pattern_matches(pattern: &str, key_path: &str) -> bool {
    if pattern_matches_case_sensitive(pattern, key_path) {
        return true;
    }
    // Field names differ in case across sources for the same concept
    // (kubectl env vars are UPPERCASE: `AWS_SECRET_ACCESS_KEY` must hit a
    // `*secret*` rule). Retry lowercased; skipped when both sides are
    // already lowercase, so the common case pays nothing extra.
    if pattern.bytes().any(|b| b.is_ascii_uppercase())
        || key_path.bytes().any(|b| b.is_ascii_uppercase())
    {
        return pattern_matches_case_sensitive(
            &pattern.to_ascii_lowercase(),
            &key_path.to_ascii_lowercase(),
        );
    }
    false
}

fn pattern_matches_case_sensitive(pattern: &str, key_path: &str) -> bool {
    // Fast path: `*` matches everything.
    if pattern == "*" {
        return true;
    }
    // Fast path: exact match.
    if pattern == key_path {
        return true;
    }
    // Fast path: no wildcards — only the exact match above can succeed.
    if !pattern.contains('*') {
        return false;
    }
    // Dot-path glob: `*.suffix` — requires a dot boundary before the suffix
    // so that `*.password` matches `db.password` but not `dbpassword`.
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if !suffix.contains('*')
            && (key_path == suffix
                || key_path
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.')))
        {
            return true;
        }
    }
    // Dot-path glob: `prefix.*` — `db.*` matches `db.host`, `db.nested.key`.
    if let Some(prefix) = pattern.strip_suffix(".*") {
        if !prefix.contains('*')
            && key_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'))
        {
            return true;
        }
    }
    // General multi-wildcard glob: split on `*` and verify segments appear in
    // order. This handles patterns like `*password*`, `*['key']`, `a*b*c`.
    glob_matches(pattern, key_path)
}

use crate::allowlist::glob_matches;

/// Compute Shannon entropy of `data` in bits per character.
///
/// Returns `0.0` for empty input. Uses a fixed 256-element frequency table
/// so the cost is O(n) time and O(1) space regardless of alphabet size.
#[inline]
#[allow(clippy::cast_precision_loss)]
pub(crate) fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

/// Return the first [`FieldNameSignal`] whose key pattern matches `key`.
///
/// `key` is the **bare** field name (leaf key only, not the full dot-path).
#[must_use]
pub(crate) fn find_field_signal<'a>(
    key: &str,
    signals: &'a [FieldNameSignal],
) -> Option<&'a FieldNameSignal> {
    signals.iter().find(|sig| sig.matches_key(key))
}

/// Replace `value` via the mapping store when its entropy meets the signal's gate.
///
/// Returns `Some(replacement)` when the value's Shannon entropy is at or above
/// `sig.threshold`, or `None` when the entropy is too low to be a real secret
/// (e.g. `"Bearer"`, `"basic"`, `"true"`).
pub(crate) fn replace_by_signal(
    value: &str,
    sig: &FieldNameSignal,
    store: &MappingStore,
) -> Result<Option<String>> {
    if value.is_empty() {
        return Ok(None);
    }
    if shannon_entropy(value.as_bytes()) < sig.threshold {
        return Ok(None);
    }
    let replaced = store.get_or_insert(&sig.category, value)?;
    register_escaped_aliases(store, &sig.category, value, replaced.as_str());
    if replaced != value {
        note_field_replacement();
    }
    Ok(Some(replaced.to_string()))
}

/// Return the first rule in `profile` whose pattern matches `key_path`.
///
/// Supports exact matches and glob patterns — see [`pattern_matches`] for the
/// full pattern syntax including dot-path globs and bracket notation.
#[must_use]
pub(crate) fn find_matching_rule<'a>(
    key_path: &str,
    profile: &'a FileTypeProfile,
) -> Option<&'a FieldRule> {
    find_matching_rule_with_siblings(key_path, profile, None)
}

/// Like [`find_matching_rule`], but with sibling context: a rule carrying a
/// `when_sibling` predicate matches only when the same object's sibling field
/// satisfies it. Without context (`None`) such rules never match and
/// evaluation falls through to later rules in the list.
#[must_use]
pub(crate) fn find_matching_rule_with_siblings<'a>(
    key_path: &str,
    profile: &'a FileTypeProfile,
    siblings: Option<&std::collections::HashMap<String, String>>,
) -> Option<&'a FieldRule> {
    profile.fields.iter().find(|rule| {
        pattern_matches(&rule.pattern, key_path)
            && match &rule.when_sibling {
                None => true,
                Some(ws) => siblings.is_some_and(|m| {
                    m.get(&ws.key)
                        .is_some_and(|v| ws.equals.iter().any(|e| e == v))
                }),
            }
    })
}

/// Whether any rule with a `when_sibling` predicate pattern-matches this
/// path — the signal that a span walker must defer the field's decision
/// until the whole object's scalar members are known.
#[must_use]
pub(crate) fn path_needs_sibling_context(key_path: &str, profile: &FileTypeProfile) -> bool {
    profile
        .fields
        .iter()
        .any(|rule| rule.when_sibling.is_some() && pattern_matches(&rule.pattern, key_path))
}

// ---------------------------------------------------------------------------
// Sub-processor dispatch
// ---------------------------------------------------------------------------

/// Delegate `content` to the processor named in `rule.sub_processor`.
///
/// Builds a synthetic [`FileTypeProfile`] from the rule's `sub_fields` and
/// calls the appropriate built-in processor directly. Returns the processed
/// content as a `String`. Shared by parent processors that embed structured
/// content (key_value heredocs, command_output blocks).
pub(crate) fn process_sub_content(
    content: &str,
    rule: &FieldRule,
    store: &MappingStore,
) -> Result<String> {
    use env_proc::EnvProcessor;
    use ini_proc::IniProcessor;
    use json_proc::JsonProcessor;
    use log_line::LogLineProcessor;
    use toml_proc::TomlProcessor;
    use yaml_proc::YamlProcessor;

    let name = rule
        .sub_processor
        .as_deref()
        .ok_or_else(|| SanitizeError::InvalidConfig("sub_processor not set".into()))?;

    let sub_profile = FileTypeProfile {
        processor: name.to_owned(),
        extensions: Vec::new(),
        include: Vec::new(),
        exclude: Vec::new(),
        fields: rule.sub_fields.clone(),
        options: std::collections::HashMap::new(),
        field_name_signals: Vec::new(),
    };

    let bytes = content.as_bytes();
    let out = match name {
        "yaml" => YamlProcessor.process(bytes, &sub_profile, store)?,
        "json" => JsonProcessor.process(bytes, &sub_profile, store)?,
        "toml" => TomlProcessor.process(bytes, &sub_profile, store)?,
        "ini" => IniProcessor.process(bytes, &sub_profile, store)?,
        "env" => EnvProcessor.process(bytes, &sub_profile, store)?,
        "log_line" => LogLineProcessor::new().process(bytes, &sub_profile, store)?,
        other => {
            return Err(SanitizeError::InvalidConfig(format!(
                "unknown sub_processor '{other}' — supported: yaml, json, toml, ini, env, log_line"
            )))
        }
    };

    String::from_utf8(out).map_err(|e| {
        SanitizeError::IoError(std::io::Error::other(format!(
            "sub-processor output is not UTF-8: {e}"
        )))
    })
}

// ---------------------------------------------------------------------------
// Shared tree walker
// ---------------------------------------------------------------------------

/// Visitor interface over a structured value tree.
///
/// Implemented by [`serde_json::Value`], [`serde_yaml_ng::Value`], and
/// [`toml::Value`] so that [`walk_tree`] can drive sanitization without
/// knowing the format it is operating on.
pub(crate) trait TreeNode {
    /// Call `f(key, child)` for every entry in this map node.
    /// Is a no-op (returns `Ok(())`) if this node is not a map.
    fn for_each_map_entry<F>(&mut self, f: F) -> Result<()>
    where
        F: FnMut(&str, &mut Self) -> Result<()>;

    /// Call `f(item)` for every item in this sequence node.
    /// Is a no-op (returns `Ok(())`) if this node is not a sequence.
    fn for_each_seq_item<F>(&mut self, f: F) -> Result<()>
    where
        F: FnMut(&mut Self) -> Result<()>;

    /// Mutable access to the inner `String` if this is a string node.
    fn as_str_mut(&mut self) -> Option<&mut String>;

    /// `true` if this is a non-string primitive scalar (number, bool, datetime, …).
    fn is_scalar(&self) -> bool;

    /// String representation used as the replacement input for scalar values.
    fn scalar_to_string(&self) -> String;

    /// Replace this node's content with a string value in-place.
    fn set_string(&mut self, s: String);
}

/// Recursively walk a structured value tree, replacing matched leaf values.
///
/// This is the shared implementation for the JSON, YAML, and TOML processors.
/// Each processor implements [`TreeNode`] for its own value type and wraps
/// this call in a thin format-named function.
pub(crate) fn walk_tree<V: TreeNode>(
    value: &mut V,
    prefix: &str,
    profile: &FileTypeProfile,
    store: &MappingStore,
    depth: usize,
    format_name: &str,
) -> Result<()> {
    if depth > limits::DEFAULT_DEPTH {
        return Err(SanitizeError::RecursionDepthExceeded(format!(
            "{format_name} recursion depth exceeds limit of {}",
            limits::DEFAULT_DEPTH
        )));
    }
    // Sibling pre-pass: when the profile carries `when_sibling` rules,
    // collect this object's scalar members first so those rules can be
    // evaluated with full context (the sibling may appear after the value
    // in member order). Values are the pre-replacement originals.
    let mut siblings: Option<std::collections::HashMap<String, String>> = None;
    if profile.fields.iter().any(|r| r.when_sibling.is_some()) {
        let mut map = std::collections::HashMap::new();
        value.for_each_map_entry(|key, v| {
            if let Some(s) = v.as_str_mut() {
                map.insert(key.to_string(), s.clone());
            } else if v.is_scalar() {
                map.insert(key.to_string(), v.scalar_to_string());
            }
            Ok(())
        })?;
        siblings = Some(map);
    }
    value.for_each_map_entry(|key, v| {
        let path = build_path(prefix, key);
        if let Some(s) = v.as_str_mut() {
            if let Some(rule) = find_matching_rule_with_siblings(&path, profile, siblings.as_ref())
            {
                *s = replace_value(s, rule, store)?;
            } else if let Some(sig) = find_field_signal(key, &profile.field_name_signals) {
                if let Some(replaced) = replace_by_signal(s, sig, store)? {
                    *s = replaced;
                }
            }
        } else if v.is_scalar() {
            if let Some(rule) = find_matching_rule_with_siblings(&path, profile, siblings.as_ref())
            {
                let repr = v.scalar_to_string();
                let replaced = replace_value(&repr, rule, store)?;
                v.set_string(replaced);
            } else if let Some(sig) = find_field_signal(key, &profile.field_name_signals) {
                let repr = v.scalar_to_string();
                if let Some(replaced) = replace_by_signal(&repr, sig, store)? {
                    v.set_string(replaced);
                }
            }
        } else {
            walk_tree(v, &path, profile, store, depth + 1, format_name)?;
        }
        Ok(())
    })?;
    value.for_each_seq_item(|item| {
        // Array elements are path-transparent (mirrors the span walker in
        // json_proc): a string/scalar element is matched against the parent
        // path, so a rule `args` scrubs every element of `"args": […]`.
        if item.as_str_mut().is_some() || item.is_scalar() {
            if let Some(rule) = find_matching_rule(prefix, profile) {
                let repr = match item.as_str_mut() {
                    Some(s) => s.clone(),
                    None => item.scalar_to_string(),
                };
                let replaced = replace_value(&repr, rule, store)?;
                item.set_string(replaced);
            } else {
                let leaf_key = prefix.rsplit('.').next().unwrap_or(prefix);
                if let Some(sig) = find_field_signal(leaf_key, &profile.field_name_signals) {
                    let repr = match item.as_str_mut() {
                        Some(s) => s.clone(),
                        None => item.scalar_to_string(),
                    };
                    if let Some(replaced) = replace_by_signal(&repr, sig, store)? {
                        item.set_string(replaced);
                    }
                }
            }
            Ok(())
        } else {
            walk_tree(item, prefix, profile, store, depth + 1, format_name)
        }
    })
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod apply_edits_tests {
    use super::{apply_edits, Replacement};

    #[test]
    fn valid_edits_apply_in_order() {
        let content = b"aaa bbb ccc";
        let edits = vec![Replacement::new(4, 7, "X"), Replacement::new(0, 3, "Y")];
        let out = apply_edits(content, edits).unwrap();
        assert_eq!(out, b"Y X ccc");
    }

    #[test]
    fn invalid_edits_error_instead_of_silently_dropping() {
        // Regression: overlapping / out-of-range edits used to be skipped
        // with `continue`, silently leaving the matched secret in the output.
        let content = b"0123456789";
        for bad in [
            vec![Replacement::new(0, 5, "A"), Replacement::new(3, 8, "B")], // overlap
            vec![Replacement::new(4, 20, "A")],                             // past end
            vec![Replacement::new(6, 2, "A")],                              // inverted
        ] {
            let err = apply_edits(content, bad).expect_err("invalid edit must error");
            assert!(
                err.to_string().contains("span"),
                "expected span-edit error, got: {err}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::category::Category;

    // ── register_escaped_aliases ─────────────────────────────────────────────

    #[test]
    fn escaped_aliases_cover_all_formats() {
        let gen = std::sync::Arc::new(crate::generator::HmacGenerator::new([7u8; 32]));
        let store = MappingStore::new(gen, None);
        let cat = Category::AuthToken;
        // A value with a quote and a backslash → distinct escaped forms register.
        let sanitized = store.get_or_insert(&cat, r#"a"b\c"#).unwrap().to_string();
        register_escaped_aliases(&store, &cat, r#"a"b\c"#, &sanitized);
        // JSON/YAML/TOML body escaping (`\"` + `\\`) is now an alias.
        assert_eq!(
            store.get_or_insert(&cat, r#"a\"b\\c"#).unwrap().as_str(),
            sanitized
        );
        // XML double-quoted-attribute form (`&quot;`, `\` literal) is an alias.
        assert_eq!(
            store.get_or_insert(&cat, "a&quot;b\\c").unwrap().as_str(),
            sanitized
        );
        // CSV quote-doubling form is an alias.
        assert_eq!(
            store.get_or_insert(&cat, r#"a""b\c"#).unwrap().as_str(),
            sanitized
        );
    }

    // ── shannon_entropy ──────────────────────────────────────────────────────

    #[test]
    #[allow(clippy::float_cmp)]
    fn entropy_empty_is_zero() {
        assert_eq!(shannon_entropy(b""), 0.0);
    }

    #[test]
    #[allow(clippy::float_cmp)]
    fn entropy_single_byte_is_zero() {
        // All characters the same → zero entropy.
        assert_eq!(shannon_entropy(b"aaaa"), 0.0);
    }

    #[test]
    fn entropy_two_equal_symbols_is_one_bit() {
        // "ab" repeated — 2 equally likely symbols → exactly 1.0 bit.
        assert!((shannon_entropy(b"abababab") - 1.0).abs() < 1e-10);
    }

    #[test]
    fn entropy_high_for_random_hex() {
        // 32-char hex string should be well above 3.5 bits/char.
        let h = shannon_entropy(b"a3f8c2d1e9b7f4a2c8d3e1b9f7a4c2d1");
        assert!(h > 3.5, "expected entropy > 3.5, got {h}");
    }

    #[test]
    fn entropy_low_for_word() {
        // "Bearer" uses only 5 distinct chars, should be below 3.0.
        let h = shannon_entropy(b"Bearer");
        assert!(h < 3.0, "expected entropy < 3.0, got {h}");
    }

    // ── FieldNameSignal::matches_key ─────────────────────────────────────────

    #[test]
    fn signal_matches_exact_key() {
        let sig = FieldNameSignal::new("^password$", Category::AuthToken, None, 3.5).unwrap();
        assert!(sig.matches_key("password"));
        assert!(!sig.matches_key("db_password"));
        assert!(!sig.matches_key("PASSWORD_HASH"));
    }

    #[test]
    fn signal_match_is_case_insensitive() {
        let sig = FieldNameSignal::new("^password$", Category::AuthToken, None, 3.5).unwrap();
        assert!(sig.matches_key("PASSWORD"));
        assert!(sig.matches_key("Password"));
    }

    #[test]
    fn signal_alternation_pattern() {
        let sig =
            FieldNameSignal::new(r"^(password|secret|token)$", Category::AuthToken, None, 3.5)
                .unwrap();
        assert!(sig.matches_key("password"));
        assert!(sig.matches_key("secret"));
        assert!(sig.matches_key("token"));
        assert!(!sig.matches_key("token_type"));
    }

    #[test]
    fn signal_invalid_regex_returns_error() {
        let result = FieldNameSignal::new("[invalid(", Category::AuthToken, None, 3.5);
        assert!(result.is_err());
    }

    #[test]
    fn signal_default_label_derived_from_pattern() {
        let sig = FieldNameSignal::new("^secret$", Category::AuthToken, None, 3.5).unwrap();
        assert_eq!(sig.label, "field-signal:^secret$");
    }

    #[test]
    fn signal_custom_label_preserved() {
        let sig = FieldNameSignal::new(
            "^secret$",
            Category::AuthToken,
            Some("my-label".into()),
            3.5,
        )
        .unwrap();
        assert_eq!(sig.label, "my-label");
    }

    // ── find_field_signal ────────────────────────────────────────────────────

    #[test]
    fn find_returns_none_for_empty_signals() {
        assert!(find_field_signal("password", &[]).is_none());
    }

    #[test]
    fn find_returns_first_matching_signal() {
        let s1 = FieldNameSignal::new("^password$", Category::AuthToken, Some("s1".into()), 3.0)
            .unwrap();
        let s2 =
            FieldNameSignal::new("^token$", Category::AuthToken, Some("s2".into()), 3.5).unwrap();
        let signals = vec![s1, s2];

        let found = find_field_signal("token", &signals).unwrap();
        assert_eq!(found.label, "s2");
    }

    #[test]
    fn find_returns_none_when_no_match() {
        let sig = FieldNameSignal::new("^password$", Category::AuthToken, None, 3.5).unwrap();
        assert!(find_field_signal("hostname", &[sig]).is_none());
    }
}
