//! Scanner configuration, limits and shared constants.

use crate::error::{Result, SanitizeError};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Default chunk size: 1 MiB.
pub(super) const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

/// Default overlap size: 4 KiB.
pub(super) const DEFAULT_OVERLAP_SIZE: usize = 4096;

/// Maximum compiled regex automaton size (bytes). Prevents DoS via
/// pathologically complex user-supplied patterns.
pub(super) const REGEX_SIZE_LIMIT: usize = 1 << 20; // 1 MiB

/// Maximum DFA cache size (bytes) per regex.
pub(super) const REGEX_DFA_SIZE_LIMIT: usize = 1 << 20; // 1 MiB

/// Hard ceiling on the combined RegexSet automaton budget.
/// The per-pattern limit is multiplied by the pattern count so that a large
/// pattern set can still compile, but without this cap a pathological secrets
/// file with 10 000 patterns could claim up to ~20 GiB of automaton memory.
pub(super) const REGEX_SET_SIZE_CAP: usize = 256 * 1024 * 1024; // 256 MiB

/// Maximum number of regex-bound patterns allowed in a single scanner
/// (F-05 fix). The `RegexSet` automaton memory scales linearly with pattern
/// count. With 1 MiB size/DFA limits per pattern, 10 000 patterns could
/// allocate up to ~20 GiB of automaton memory.  This cap prevents
/// accidental resource exhaustion.  Literal patterns are exempt: they are
/// matched by Aho-Corasick, not the `RegexSet` (see
/// [`MAX_LITERAL_PATTERNS`]).  Override via
/// [`StreamScanner::new_with_max_patterns`](super::StreamScanner::new_with_max_patterns) if needed.
pub(super) const DEFAULT_MAX_PATTERNS: usize = 10_000;

/// Maximum number of literal patterns allowed in a single scanner.
///
/// Literals compile into a single Aho-Corasick automaton whose memory scales
/// with total literal bytes, not with a per-pattern automaton budget, so this
/// cap is far looser than [`DEFAULT_MAX_PATTERNS`]. A profile pass over a
/// large input (e.g. a full Dataiku DATA_DIR) legitimately discovers tens of
/// thousands of field values; the cap only guards against a pathological
/// input claiming unbounded automaton memory.
pub(super) const MAX_LITERAL_PATTERNS: usize = 500_000;

/// Fixed marker emitted in place of a single match that is longer than the
/// scanner is willing to buffer (see [`StreamScanner::scan_reader_with_callbacks`](super::StreamScanner::scan_reader_with_callbacks)).
///
/// Such a match cannot be length-preserved (we never hold all of it in memory),
/// so the scanner fails closed: it redacts the entire over-long run with this
/// marker rather than risk emitting any of its bytes verbatim.
pub(super) const OVERLONG_MARKER: &[u8] = b"__SANITIZED_OVERLONG__";

/// Pattern label reported via `on_match` for an over-long redaction.
pub(super) const OVERLONG_LABEL: &str = "overlong-redacted";

/// Label suffix that marks patterns as key-value-only.
///
/// Patterns whose label ends with this suffix are excluded from the streaming
/// scanner pass (`for_structured_pass`) because the key-value processor
/// resolves their values structurally and the scanner would produce spurious
/// duplicate replacements on the surrounding syntax.
pub const KV_LABEL_SUFFIX: &str = "_kv";

/// Minimum length for a structured-field-discovered value to be reused as a
/// scanner literal — both for in-run propagation (the augmented scanner and
/// per-entry structured passes) and for persistence to a secrets file.
///
/// Values shorter than this (e.g. a `v`, `id`, or a bare digit from a job-args
/// field) match too much unrelated text: as a scanner literal they corrupt the
/// current run (timestamps, paths, protocol strings), and once written to the
/// secrets file they poison *every* future run. Every path that turns store
/// entries into literal patterns must share this threshold so a value is never
/// persisted that the scanner itself would reject.
pub const MIN_DISCOVERED_LITERAL_LEN: usize = 4;

/// Whether a discovered structured value is safe to seed as a bundle-wide
/// scan literal.
///
/// Two gates: the flat length floor ([`MIN_DISCOVERED_LITERAL_LEN`]), and a
/// digit-shape rule — pure-digit values shorter than 5 chars are rejected
/// even when they pass the length floor, because a 4-digit discovered value
/// (`2026`, `8080`) collides with years, ports, and timestamp components in
/// every other file of the bundle.
#[must_use]
pub fn literal_seed_acceptable(s: &str) -> bool {
    if s.len() < MIN_DISCOVERED_LITERAL_LEN {
        return false;
    }
    !(s.len() < 5 && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Configuration for the streaming scanner.
///
/// # Tuning Guide
///
/// | Workload               | `chunk_size` | `overlap_size` |
/// |------------------------|--------------|----------------|
/// | Small files (< 10 MB)  | 256 KiB      | 1 KiB          |
/// | General purpose        | 1 MiB        | 4 KiB          |
/// | Large files (> 1 GB)   | 4–8 MiB      | 8 KiB          |
/// | Memory-constrained     | 64 KiB       | 1 KiB          |
///
/// `overlap_size` should be ≥ the longest expected match. Most secret
/// patterns (API keys, emails, SSNs) are well under 256 bytes, so the
/// 4 KiB default provides ample margin.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ScanConfig {
    /// Size of each chunk read from the input (bytes).
    ///
    /// Larger chunks improve throughput (fewer syscalls) but use more
    /// memory. Default: 1 MiB.
    pub chunk_size: usize,

    /// Overlap between consecutive chunks (bytes).
    ///
    /// Must be ≥ the maximum expected match length. Patterns whose
    /// matches can exceed this length risk being missed at chunk
    /// boundaries. Default: 4 KiB.
    pub overlap_size: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            overlap_size: DEFAULT_OVERLAP_SIZE,
        }
    }
}

impl ScanConfig {
    /// Create a new configuration with explicit values.
    #[must_use]
    pub fn new(chunk_size: usize, overlap_size: usize) -> Self {
        Self {
            chunk_size,
            overlap_size,
        }
    }

    /// Validate the configuration, returning an error if invalid.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::InvalidConfig`] if `chunk_size` is zero
    /// or `overlap_size >= chunk_size`.
    pub fn validate(&self) -> Result<()> {
        if self.chunk_size == 0 {
            return Err(SanitizeError::InvalidConfig(
                "chunk_size must be > 0".into(),
            ));
        }
        if self.overlap_size >= self.chunk_size {
            return Err(SanitizeError::InvalidConfig(
                "overlap_size must be < chunk_size".into(),
            ));
        }
        Ok(())
    }
}
