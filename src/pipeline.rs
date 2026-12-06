//! The per-content redaction pipeline shared by every front end.
//!
//! One buffered piece of content (a file, stdin, or an archive entry) goes
//! through the same three steps wherever it comes from:
//!
//! 1. **Structured pass** ([`ContentPipeline::structured_base`]): when a
//!    [`FileTypeProfile`] matches the content's name, its processor redacts the
//!    profile's fields — in place via byte-span edits when the processor
//!    supports them, otherwise by taking the processor's own redacted output.
//!    Either way the store learns every replaced value.
//! 2. **Format-preserving scan** ([`ContentPipeline::format_preserving_scanner`]):
//!    the base scanner, minus structure-corrupting patterns, plus every value
//!    the structured pass discovered, runs over the structured result so the
//!    same values are caught in comments and unstructured regions.
//! 3. **Entropy** ([`ContentPipeline::apply_entropy`]): high-entropy tokens
//!    the patterns missed are replaced.
//!
//! Keeping these steps in one place is what keeps the CLI, the archive
//! processor and the MCP server (which runs the CLI) from drifting apart.

use std::collections::HashMap;
use std::sync::Arc;

use tracing::warn;

use crate::entropy::{entropy_scan_bytes, merge_entropy_counts, EntropyConfig};
use crate::error::{Result, SanitizeError};
use crate::processor::profile::FileTypeProfile;
use crate::processor::registry::ProcessorRegistry;
use crate::scanner::{literal_seed_acceptable, ScanPattern, ScanStats, StreamScanner};
use crate::store::{MappingStore, StoreSnapshot};

/// Report label prefix for a literal pattern built from a profile-discovered
/// value: the label is this prefix plus the value's category, never the value.
/// The same prefix is used whether the literal is applied run-wide or to one
/// file's format-preserving pass.
pub const DISCOVERED_LABEL_PREFIX: &str = "profile-discovered:";

/// Report label for structured field values replaced in place by span edits.
/// The edit path does not track which rule fired per value, so these share
/// one bucket.
pub const FIELD_EDIT_LABEL: &str = "profile-field";

/// Fold `count` in-place structured field edits into `stats`, so they appear
/// in the totals and the per-label counts. Span edits are never re-matched by
/// the scanner (the bytes are already redacted), so without this they would
/// be invisible. No-op when `count == 0`.
pub fn record_field_edits(stats: &mut ScanStats, count: usize) {
    if count == 0 {
        return;
    }
    let count = count as u64;
    stats.matches_found += count;
    stats.replacements_applied += count;
    *stats
        .pattern_counts
        .entry(FIELD_EDIT_LABEL.to_string())
        .or_insert(0) += count;
}

/// Everything one piece of content needs to be sanitized.
///
/// All fields are borrowed, so a pipeline is cheap to build per call and is
/// `Copy`.
#[derive(Clone, Copy)]
pub struct ContentPipeline<'a> {
    /// The run's base scanner (already augmented with any discovered
    /// literals the caller wants applied everywhere).
    pub scanner: &'a Arc<StreamScanner>,
    /// Structured processors.
    pub registry: &'a ProcessorRegistry,
    /// The run's shared mapping store.
    pub store: &'a Arc<MappingStore>,
    /// File-type profiles that select a structured processor by file name.
    pub profiles: &'a [FileTypeProfile],
    /// Entropy-detection configs; empty disables the entropy step.
    pub entropy_configs: &'a [EntropyConfig],
    /// Stop at the first structured-processing error instead of warning and
    /// falling back to the plain scanner.
    pub strict: bool,
}

impl<'a> ContentPipeline<'a> {
    /// The profile whose file-name glob matches `filename`, if any.
    #[must_use]
    pub fn profile_for(&self, filename: &str) -> Option<&'a FileTypeProfile> {
        self.profiles.iter().find(|p| p.matches_filename(filename))
    }

    /// Run the structured pass over `content`.
    ///
    /// Returns the bytes the format-preserving scanner should run over,
    /// paired with the number of field values the structured pass replaced:
    ///
    /// - edit-applied bytes and the edit count, when the processor supports
    ///   byte-span edits;
    /// - the processor's redacted output and its replacement count
    ///   otherwise. Every field value is already replaced in these bytes,
    ///   whatever its length; the scanner only adds the same values where
    ///   they recur outside their fields;
    /// - `None` when no profile matches, the processor declines, or (without
    ///   [`strict`](Self::strict)) processing fails. The caller then
    ///   uses the plain scanner over the original bytes.
    ///
    /// # Errors
    ///
    /// With [`strict`](Self::strict), the processor's error.
    pub fn structured_base(
        &self,
        content: &[u8],
        filename: &str,
    ) -> Result<Option<(Vec<u8>, usize)>> {
        Ok(match self.structured_pass(content, filename)? {
            StructuredPass::Redacted(bytes, count) => Some((bytes, count)),
            StructuredPass::None => None,
        })
    }

    /// Discovery: run the structured pass over `content` only for its side
    /// effect of recording field values in the store, so a later scanner can
    /// redact them everywhere. Returns whether the structured pass applied.
    ///
    /// Uses exactly the logic of [`structured_base`](Self::structured_base)
    /// (edit pass first, then the processor's own output), so discovery and
    /// output agree on which values a file contributes.
    ///
    /// # Errors
    ///
    /// With [`strict`](Self::strict), the processor's error.
    pub fn discover(&self, content: &[u8], filename: &str) -> Result<bool> {
        Ok(!matches!(
            self.structured_pass(content, filename)?,
            StructuredPass::None
        ))
    }

    fn structured_pass(&self, content: &[u8], filename: &str) -> Result<StructuredPass> {
        let Some(profile) = self.profile_for(filename) else {
            return Ok(StructuredPass::None);
        };
        // Prefer span-based edit mode: exact, format-preserving, leak-free.
        match self.registry.process_to_edits(content, profile, self.store) {
            Ok(Some((bytes, count))) => return Ok(StructuredPass::Redacted(bytes, count)),
            Ok(None) => {}
            Err(e) if self.strict => return Err(e),
            Err(e) => warn!(
                file = %filename,
                error = %e,
                "structured edit pass failed; using the processor's re-serialized \
                 output, which loses the file's comments and layout"
            ),
        }
        // No span edits: use the processor's own redacted output. Rescanning
        // the original bytes instead would miss every field value the
        // scanner's literal gate rejects (under four characters, or a
        // four-digit number), and those would ship verbatim.
        match self.registry.process_counted(content, profile, self.store) {
            Ok(Some((bytes, count))) => Ok(StructuredPass::Redacted(bytes, count)),
            Ok(None) => Ok(StructuredPass::None),
            Err(e) if self.strict => Err(e),
            Err(e) => {
                warn!(
                    file = %filename,
                    error = %e,
                    "structured processing failed, falling back to scanner"
                );
                Ok(StructuredPass::None)
            }
        }
    }

    /// The scanner for structured content: the base scanner without
    /// structure-corrupting patterns, plus a literal pattern for every
    /// acceptable value the store gained since `since`.
    ///
    /// # Errors
    ///
    /// Scanner construction failures.
    pub fn format_preserving_scanner(&self, since: StoreSnapshot) -> Result<StreamScanner> {
        self.scanner
            .for_structured_pass(self.discovered_literals(since))
    }

    /// A literal pattern for every value the store gained since `since` that
    /// passes [`literal_seed_acceptable`]. Callers that cache the
    /// no-extra-literal structured scanner use this to skip a rebuild when it
    /// is empty.
    #[must_use]
    pub fn discovered_literals(&self, since: StoreSnapshot) -> Vec<ScanPattern> {
        self.store
            .iter_since(since)
            .filter(|(_, original, _)| literal_seed_acceptable(original.as_str()))
            .filter_map(|(category, original, _)| {
                // Label by category, never the value (labels appear in
                // user-facing report/findings/summary output, which must
                // contain no secrets).
                let label = format!("{DISCOVERED_LABEL_PREFIX}{category}");
                match ScanPattern::from_literal(original.as_str(), category, label) {
                    Ok(pat) => Some(pat),
                    Err(e) => {
                        warn!(error = %e, "could not compile field literal pattern");
                        None
                    }
                }
            })
            .collect()
    }

    /// Run the entropy step over sanitized `bytes`, returning the output and
    /// the per-label replacement counts. Returns the input unchanged when no
    /// entropy config is set.
    ///
    /// # Errors
    ///
    /// Store failures. Fail-closed: on error no output is returned.
    pub fn entropy(&self, bytes: &[u8]) -> Result<(Vec<u8>, HashMap<String, u64>)> {
        entropy_scan_bytes(bytes, self.entropy_configs, self.store)
    }

    /// Report that the entropy step cannot run over `name` (it is streamed,
    /// not buffered). Does nothing when no entropy config is set; otherwise
    /// logs a warning, or fails under [`strict`](Self::strict). Every
    /// front end calls this instead of skipping entropy silently.
    ///
    /// # Errors
    ///
    /// [`SanitizeError::EntropySkipped`] with [`strict`](Self::strict).
    pub fn entropy_skipped(&self, name: &str, reason: &str) -> Result<()> {
        if self.entropy_configs.is_empty() {
            return Ok(());
        }
        if self.strict {
            return Err(SanitizeError::EntropySkipped {
                name: name.to_string(),
                reason: reason.to_string(),
            });
        }
        warn!(file = %name, reason, "entropy detection skipped");
        Ok(())
    }

    /// [`entropy`](Self::entropy) with the counts merged into `stats`. Does
    /// not copy when no entropy config is set.
    ///
    /// # Errors
    ///
    /// Store failures. Fail-closed: on error no output is returned.
    pub fn apply_entropy(&self, bytes: Vec<u8>, stats: &mut ScanStats) -> Result<Vec<u8>> {
        if self.entropy_configs.is_empty() {
            return Ok(bytes);
        }
        let (out, counts) = self.entropy(&bytes)?;
        merge_entropy_counts(stats, counts);
        Ok(out)
    }
}

/// Outcome of the structured pass over one piece of content.
enum StructuredPass {
    /// The redacted bytes (span edits, or the processor's output) and the
    /// number of field values replaced.
    Redacted(Vec<u8>, usize),
    /// No profile, the processor declined, or (non-strict) it failed.
    None,
}
