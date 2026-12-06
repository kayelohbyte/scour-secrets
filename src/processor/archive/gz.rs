//! Standalone single-file gzip processing.

use super::{strip_gz_suffix, ArchiveProcessor, ArchiveStats};
use crate::error::Result;
use std::io::{Read, Write};

impl ArchiveProcessor {
    // Standalone single-file gzip processing
    // -----------------------------------------------------------------------

    /// Process a standalone single-file gzip stream (`config.json.gz` — not
    /// `.tar.gz`, which [`Self::process_tar_gz`] handles), giving it the same
    /// treatment `.gz` entries inside archives receive: decompress (bounded,
    /// magic-checked), sanitize under the inner name so structured processors
    /// and profiles apply, and recompress. Content that is not valid gzip
    /// takes the raw streaming-scanner fallback; with `force_text` the raw
    /// byte scanner runs over the compressed stream unchanged.
    ///
    /// `name` should be the file's base name — it determines the inner name
    /// (`config.json.gz` → `config.json`) used for format detection.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::ArchiveError`](crate::error::SanitizeError::ArchiveError) on I/O failures.
    pub fn process_gz<R: Read, W: Write>(
        &self,
        name: &str,
        mut reader: R,
        mut writer: W,
    ) -> Result<ArchiveStats> {
        let mut stats = ArchiveStats::default();
        match strip_gz_suffix(name) {
            Some(inner_name) if !self.force_text => {
                self.sanitize_gz_entry(
                    name,
                    inner_name,
                    &mut reader,
                    &mut writer,
                    &mut stats,
                    None,
                    0,
                )?;
            }
            inner => {
                let reason = if inner.is_some() {
                    "--force-text scans the compressed .gz bytes as a stream"
                } else {
                    "not a .gz name, scanned as a raw stream"
                };
                self.scan_streaming(name, &mut reader, &mut writer, &mut stats, reason)?;
            }
        }
        stats.files_processed += 1;
        Ok(stats)
    }
}
