//! Scan patterns: compilation, literal/regex kinds, and the guards
//! (word boundaries, hex-run continuation) applied to candidate matches.

use super::{compile_err, REGEX_DFA_SIZE_LIMIT, REGEX_SIZE_LIMIT};
use crate::category::Category;
use crate::error::Result;
use regex::bytes::{Regex, RegexBuilder};

// ---------------------------------------------------------------------------
// Scan pattern
// ---------------------------------------------------------------------------

/// A pattern rule defining what to scan for and how to categorize matches.
///
/// Wraps a compiled [`regex::bytes::Regex`] with a [`Category`] for
/// replacement lookups and a human-readable label for reporting.
///
/// Both regex and literal patterns are supported. Literal patterns keep
/// their original text and are matched by the scanner's Aho-Corasick
/// automaton for fast multi-literal scanning.
pub struct ScanPattern {
    /// Compiled regex matcher (used for non-literal patterns and as a
    /// fallback; literal patterns are matched via Aho-Corasick instead).
    pub(super) regex: Regex,
    /// Category for replacement lookups.
    pub(super) category: Category,
    /// Human-readable label for reporting / stats.
    pub(super) label: String,
    /// Original (unescaped) literal string when created via `from_literal`.
    /// `None` for patterns created via `from_regex`.
    /// Stored so `StreamScanner` can build an Aho-Corasick automaton for
    /// fast SIMD literal matching instead of running the regex engine.
    pub(super) literal: Option<String>,
    /// Minimum match length (bytes). Matches shorter than this are discarded.
    /// For literal patterns this defaults to the byte length of the literal
    /// itself; for regex patterns it defaults to `0` (no minimum). Set from a
    /// secrets entry's `min_length` to suppress short false positives.
    pub min_length: usize,
    /// Maximum match length (bytes). Matches longer than this are discarded.
    /// Defaults to [`usize::MAX`] (no maximum). Set from a secrets entry's
    /// `max_length` to bound a greedy pattern — this also caps how far an
    /// unbounded pattern can run before the streaming scanner's over-long
    /// redaction takes over.
    pub max_length: usize,
    /// Require word boundaries (non-`[A-Za-z0-9_]` neighbours) around a
    /// literal match. Set for name-category literals: a seeded login like
    /// `admin` must not rewrite `administrators`, `adminProperties`, or path
    /// segments like `dssadmin` — matches inside larger words also bypass the
    /// allowlist, which only sees the matched span. Tokens/passwords stay
    /// substring-matched: a real secret embedded in a longer string must
    /// still be caught.
    pub(super) word_boundary: bool,
    /// Minimum Shannon entropy (bits/byte) a regex match's capture group 1
    /// (or the full match, if no capture group) must have to be accepted.
    /// `None` imposes no bound. Set from a secrets entry's `threshold` to
    /// restore a per-pattern entropy gate — e.g. for a regex ported from a
    /// tool whose original rule required high entropy on the matched token.
    /// Always `None` for literal patterns (there is nothing to gate: the
    /// literal's entropy is fixed and already known at authoring time).
    pub min_entropy: Option<f64>,
    /// Reject matches that sit inside a longer separator-delimited hex run
    /// (e.g. the first six octets of a colon-hex SHA-256 certificate
    /// fingerprint, or a hyphen-separated timestamp). Used by the MAC
    /// patterns, whose `\b` boundaries succeed mid-run because `:` and `-`
    /// are non-word characters.
    pub hex_run_guard: bool,
    /// Keyword gate (lowercase): when non-empty, the pattern is only run on a
    /// scan window that contains at least one of these, ASCII
    /// case-insensitively. Mirrors gitleaks' rule `keywords`, which keep its
    /// looser rules (a bare 40-hex alternative, a 32-char alphanumeric next
    /// to a vendor name) from firing on text that never mentions the vendor.
    /// Empty (the default) runs the pattern everywhere.
    pub(super) keywords: Vec<String>,
}

impl std::fmt::Debug for ScanPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // For literal patterns the literal text — and the regex source built
        // from it — IS the secret value; a `{:?}` in consumer logging or a
        // failing assertion must never print it. Regex-kind pattern text is
        // authored rule text (already surfaced in default labels), so it
        // stays visible for debuggability.
        let mut d = f.debug_struct("ScanPattern");
        if let Some(lit) = self.literal.as_deref() {
            d.field("pattern", &"<redacted literal>");
            d.field("literal", &format_args!("<{} bytes redacted>", lit.len()));
        } else {
            d.field("pattern", &self.regex.as_str());
            d.field("literal", &None::<&str>);
        }
        d.field("category", &self.category)
            .field("label", &self.label)
            .field("min_length", &self.min_length)
            .field("max_length", &self.max_length)
            .field("word_boundary", &self.word_boundary)
            .field("min_entropy", &self.min_entropy)
            .field("hex_run_guard", &self.hex_run_guard)
            .field("keywords", &self.keywords)
            .finish()
    }
}

impl Clone for ScanPattern {
    fn clone(&self) -> Self {
        Self {
            regex: self.regex.clone(),
            category: self.category.clone(),
            label: self.label.clone(),
            literal: self.literal.clone(),
            min_length: self.min_length,
            max_length: self.max_length,
            word_boundary: self.word_boundary,
            min_entropy: self.min_entropy,
            hex_run_guard: self.hex_run_guard,
            keywords: self.keywords.clone(),
        }
    }
}

/// The span to replace for a regex match: capture group 1, or — when group 1
/// sits in an alternative the match did not take (or matched empty) — the
/// first capture group that matched something. `None` (replace the whole
/// match) when no group did. Same rule as gitleaks' default secret group.
pub(crate) fn first_participating_group<'h>(
    cap: &regex::bytes::Captures<'h>,
) -> Option<regex::bytes::Match<'h>> {
    (1..cap.len()).find_map(|i| cap.get(i).filter(|g| !g.is_empty()))
}

impl ScanPattern {
    /// Create a pattern from a regex string.
    ///
    /// ## Capture group 1 — partial replacement
    ///
    /// If the regex contains a capture group 1 (`(...)`), only the bytes
    /// matched by that group are replaced; the bytes before and after it
    /// within the full match are emitted verbatim. This lets you write
    /// context-anchored patterns without redacting the prefix/suffix.
    /// When group 1 did not take part in a match (it sits in an untaken
    /// alternative, as in `key=(\w+)|token:(\w+)`), the first capture group
    /// that did is used instead — the same rule gitleaks applies, so its
    /// multi-branch rules port unchanged:
    ///
    /// ```text
    /// pattern: glpat-([A-Za-z0-9_-]{20})
    ///           ^^^^^^ prefix preserved
    ///                  ^^^^^^^^^^^^^^^^^^^^ group 1 → replaced
    /// ```
    ///
    /// Patterns **without** a capture group replace the entire match.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::PatternCompileError`](crate::error::SanitizeError::PatternCompileError) if the regex is invalid.
    ///
    /// # Examples
    ///
    /// ```
    /// use scour_secrets::scanner::ScanPattern;
    /// use scour_secrets::category::Category;
    ///
    /// // No capture group — full match replaced:
    /// let email = ScanPattern::from_regex(
    ///     r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    ///     Category::Email,
    ///     "email_address",
    /// ).unwrap();
    ///
    /// // Capture group 1 — prefix preserved, only the token value replaced:
    /// let token = ScanPattern::from_regex(
    ///     r"glpat-([A-Za-z0-9_-]{20})",
    ///     Category::AuthToken,
    ///     "gitlab_pat",
    /// ).unwrap();
    /// ```
    pub fn from_regex(pattern: &str, category: Category, label: impl Into<String>) -> Result<Self> {
        let regex = RegexBuilder::new(pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
            .map_err(compile_err)?;
        Ok(Self {
            regex,
            category,
            label: label.into(),
            literal: None,
            min_length: 0,
            max_length: usize::MAX,
            // Regex authors control their own boundaries (`\b` in the pattern).
            word_boundary: false,
            min_entropy: None,
            hex_run_guard: false,
            keywords: Vec::new(),
        })
    }

    /// Set the inclusive match-length bounds (bytes) for this pattern.
    ///
    /// Matches shorter than `min` or longer than `max` are discarded during
    /// scanning. `min == 0` and `max == usize::MAX` impose no bound. Used to
    /// plumb a secrets entry's `min_length` / `max_length` onto a compiled
    /// pattern without changing the public constructor signatures.
    #[must_use]
    pub fn with_length_bounds(mut self, min: usize, max: usize) -> Self {
        self.min_length = min;
        self.max_length = max;
        self
    }

    /// Set the minimum Shannon entropy (bits/byte) a match must have to be
    /// accepted. Used to plumb a secrets entry's `threshold` onto a compiled
    /// regex pattern, restoring a per-pattern entropy gate. No-op for
    /// literal patterns — call this only on patterns built via
    /// [`from_regex`](Self::from_regex).
    #[must_use]
    pub fn with_min_entropy(mut self, min_entropy: f64) -> Self {
        self.min_entropy = Some(min_entropy);
        self
    }

    /// Gate this pattern on keywords: it only runs on a scan window that
    /// contains at least one of them (ASCII case-insensitive). An empty list
    /// removes the gate. Empty strings are ignored.
    #[must_use]
    pub fn with_keywords<I, S>(mut self, keywords: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.keywords = keywords
            .into_iter()
            .map(|k| k.as_ref().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        self.keywords.sort_unstable();
        self.keywords.dedup();
        self
    }

    /// The keyword gate (lowercase; empty = ungated).
    #[must_use]
    pub fn keywords(&self) -> &[String] {
        &self.keywords
    }

    /// Enable the hex-run continuation guard (see [`ScanPattern::hex_run_guard`]).
    #[must_use]
    pub fn with_hex_run_guard(mut self) -> Self {
        self.hex_run_guard = true;
        self
    }

    /// Create a pattern from a literal string.
    ///
    /// The literal is escaped so that regex metacharacters are matched
    /// verbatim.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::PatternCompileError`](crate::error::SanitizeError::PatternCompileError) if regex compilation fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use scour_secrets::scanner::ScanPattern;
    /// use scour_secrets::category::Category;
    ///
    /// let pat = ScanPattern::from_literal(
    ///     "sk-proj-abc123secret",
    ///     Category::Custom("api_key".into()),
    ///     "openai_key",
    /// ).unwrap();
    /// ```
    pub fn from_literal(
        literal: &str,
        category: Category,
        label: impl Into<String>,
    ) -> Result<Self> {
        let escaped = regex::escape(literal);
        let regex = RegexBuilder::new(&escaped)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
            .map_err(compile_err)?;
        // Name AND Hostname literals are word-bounded: a discovered hostname
        // `host` must rewrite the label inside `sub.host.corp` (`.` is a
        // boundary) but never the substring inside `myhostname`.
        let word_boundary = matches!(category, Category::Name | Category::Hostname);
        Ok(Self {
            regex,
            category,
            label: label.into(),
            min_length: literal.len(),
            max_length: usize::MAX,
            literal: Some(literal.to_owned()),
            word_boundary,
            min_entropy: None,
            hex_run_guard: false,
            keywords: Vec::new(),
        })
    }

    /// The category this pattern maps to.
    #[must_use]
    pub fn category(&self) -> &Category {
        &self.category
    }

    /// The human-readable label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Return the raw regex pattern string for RegexSet construction.
    #[must_use]
    pub fn regex_pattern(&self) -> &str {
        self.regex.as_str()
    }
}

// ScanPattern is Send + Sync because:
// - regex::bytes::Regex is Send + Sync
// - Category is Send + Sync (it's an enum of primitives + CompactString)
// - String is Send + Sync

/// Whether `window[start..end]` sits on word boundaries: the bytes adjacent
/// to the span (when present) are not `[A-Za-z0-9_]`. Window edges count as
/// boundaries — the chunk overlap re-scans boundary-adjacent spans with
/// context, so a mid-stream edge is rare and errs toward redacting.
#[inline]
pub(super) fn word_bounded(window: &[u8], start: usize, end: usize) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let before_ok = start == 0 || !is_word(window[start - 1]);
    let after_ok = end >= window.len() || !is_word(window[end]);
    before_ok && after_ok
}

/// Hostname-literal boundaries: only alphanumerics are word chars. DNS
/// labels cannot contain `_`, and gitlabsos bakes hostnames into
/// `<hostname>_<timestamp>` directory names — so `_` is a boundary. `-` is a
/// boundary too: a discovered hostname inside a longer hyphenated name
/// (`gitlab01-sidekiq-0`, `backup-gitlab01.tar`, `pg-gitlab01-replica`) is
/// still an occurrence of it, and leaving it would leak the hostname. The
/// alphanumeric check alone still keeps `host` out of `myhostname`.
#[inline]
pub(super) fn word_bounded_hostname(window: &[u8], start: usize, end: usize) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric();
    let before_ok = start == 0 || !is_word(window[start - 1]);
    let after_ok = end >= window.len() || !is_word(window[end]);
    before_ok && after_ok
}

/// Whether the match at `window[start..end]` continues into a longer
/// separator-delimited hex run on either side. A colon-hex SHA-256
/// certificate fingerprint contains a 6-octet prefix that satisfies the MAC
/// pattern's `\b` boundaries (`:` is a non-word char), and hyphen-separated
/// timestamps do the same — the run continuation is the tell that this is
/// not a standalone MAC address.
///
/// A continuation is a separator (`:`/`-`) followed by a *complete* hex group
/// of 2–4 digits: the group must itself end at a non-word byte (or the
/// window edge). An ordinary word that merely ends or starts in a hex letter
/// (`nic-aa-bb-…`, `eth0-52:54:…`, `id=a-2001:…`) is not a run, so the
/// adjacent MAC/IPv6 address is still redacted.
#[inline]
pub(super) fn hex_run_continues(window: &[u8], start: usize, end: usize) -> bool {
    let is_sep = |b: u8| b == b':' || b == b'-';
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let group_ok = |len: usize| (2..=4).contains(&len);

    // After the match: `<sep><hex group><non-word or edge>`.
    if end < window.len() && is_sep(window[end]) {
        let run_start = end + 1;
        let run_len = window[run_start..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let run_end = run_start + run_len;
        if group_ok(run_len) && (run_end >= window.len() || !is_word(window[run_end])) {
            return true;
        }
    }
    // Before the match: `<non-word or edge><hex group><sep>`.
    if start >= 1 && is_sep(window[start - 1]) {
        let run_end = start - 1;
        let run_len = window[..run_end]
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let run_start = run_end - run_len;
        if group_ok(run_len) && (run_start == 0 || !is_word(window[run_start - 1])) {
            return true;
        }
    }
    false
}
