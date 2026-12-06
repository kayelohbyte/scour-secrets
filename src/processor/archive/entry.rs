//! Sanitizing a single archive entry: structured processors, the
//! streaming scanner, entropy, gzip-compressed and nested-archive entries.

use super::{
    nested_archive_format, read_bounded, strip_gz_suffix, ArchiveFormat, ArchiveProcessor,
    ArchiveProgress, ArchiveStats, CountingReader, CountingWriter, GZIP_MAGIC,
};
use crate::error::{Result, SanitizeError};
use crate::pipeline::ContentPipeline;
use crate::processor::limits::STRUCTURED_ENTRY_SIZE;

/// Skip reason for an entry streamed because it is over the entropy buffer.
const OVER_ENTROPY_CAP: &str = "entry over the 256 MiB in-memory cap, streamed without buffering";
use crate::processor::profile::FileTypeProfile;
use crate::scanner::ScanStats;
use std::io::{self, Read, Write};

impl ArchiveProcessor {
    /// Run the entropy pass over an entry's sanitized bytes, merging label
    /// counts into `scan_stats`. No-op (no copy) when unconfigured.
    pub(super) fn apply_entropy(
        &self,
        bytes: Vec<u8>,
        scan_stats: &mut ScanStats,
    ) -> Result<Vec<u8>> {
        self.pipeline().apply_entropy(bytes, scan_stats)
    }

    /// The shared per-content pipeline over this processor's scanner,
    /// processors, store, profiles and entropy configs.
    pub(super) fn pipeline(&self) -> ContentPipeline<'_> {
        ContentPipeline {
            scanner: &self.scanner,
            registry: &self.registry,
            store: &self.store,
            profiles: &self.profiles,
            fallback_profiles: &self.fallback_profiles,
            entropy_configs: &self.entropy_configs,
            strict: self.strict,
        }
    }

    pub(super) fn emit_entry_bytes(&self, name: &str, bytes: &[u8]) {
        if let Some(cb) = &self.entry_callback {
            cb(name, bytes);
        }
    }

    /// The profile an entry's output uses: the first configured profile
    /// matching `filename`, else the first matching fallback profile.
    pub(super) fn find_profile(&self, filename: &str) -> Option<&FileTypeProfile> {
        self.pipeline().output_profile_for(filename)
    }

    pub(super) fn emit_progress(
        &self,
        stats: &ArchiveStats,
        total_entries: Option<u64>,
        current_entry: &str,
    ) {
        if let Some(callback) = &self.progress_callback {
            callback(&ArchiveProgress {
                entries_seen: stats.files_processed + stats.entries_skipped,
                files_processed: stats.files_processed,
                entries_skipped: stats.entries_skipped,
                total_entries,
                current_entry: current_entry.to_string(),
            });
        }
    }

    /// Scrub an archive entry name (or symlink target) before it is written
    /// to the output archive.
    ///
    /// gitlabsos bakes the machine's hostname into the tarball root directory
    /// (`gitlabsos.<hostname>_<timestamp>_<services>/…`), so every entry path
    /// carries it. Contents are scrubbed by the discovered-literal pass;
    /// leaving the paths untouched would ship the identifier anyway. Matching
    /// and filtering always use the *original* path — only the written name
    /// changes — so profile include-globs keep working.
    pub(super) fn sanitize_entry_name(&self, name: &str) -> Result<String> {
        let (bytes, _stats) = self.scanner.scan_bytes(name.as_bytes())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Sanitize a file entry given its raw bytes.
    ///
    /// Returns the sanitized bytes together with a fresh [`ArchiveStats`]
    /// covering only this entry. This is the core work unit for parallel
    /// entry processing in [`process_tar_at_depth`](Self::process_tar_at_depth) and
    /// [`process_zip_at_depth`](Self::process_zip_at_depth).
    pub(super) fn sanitize_entry_bytes(
        &self,
        filename: &str,
        data: &[u8],
        entry_size_hint: Option<u64>,
        depth: u32,
    ) -> Result<(Vec<u8>, ArchiveStats)> {
        let mut out: Vec<u8> = Vec::with_capacity(data.len());
        let mut entry_stats = ArchiveStats::default();
        let mut reader = io::Cursor::new(data);
        self.sanitize_entry(
            filename,
            &mut reader,
            &mut out,
            &mut entry_stats,
            entry_size_hint,
            depth,
        )?;
        Ok((out, entry_stats))
    }

    /// Sanitize the content of a single file entry.
    ///
    /// If the entry is itself an archive (detected via extension), it is
    /// recursively processed up to `self.max_depth`. Otherwise, tries a
    /// structured processor first; falls back to the streaming scanner
    /// if no processor matches.
    ///
    /// For the streaming scanner path, the content is piped through
    /// `scan_reader` directly to the writer for memory-efficient
    /// chunk-based processing (F-02 fix: no full output buffering).
    #[allow(clippy::missing_errors_doc)] // private method
    pub(super) fn sanitize_entry(
        &self,
        filename: &str,
        reader: &mut dyn Read,
        writer: &mut dyn Write,
        stats: &mut ArchiveStats,
        entry_size_hint: Option<u64>,
        depth: u32,
    ) -> Result<()> {
        // --- Nested archive detection ---
        if let Some(nested_fmt) = nested_archive_format(filename) {
            return self.sanitize_nested_archive(
                filename,
                reader,
                writer,
                stats,
                entry_size_hint,
                nested_fmt,
                depth,
            );
        }

        // --- Single-file gzip entries (.tar.gz/.tgz matched above) ---
        // Compressed logs (`db-migrate.log.1.gz`) are decompressed before
        // scanning and recompressed after. `--force-text` keeps the raw
        // byte-scan behavior.
        if !self.force_text {
            if let Some(inner_name) = strip_gz_suffix(filename) {
                return self.sanitize_gz_entry(
                    filename,
                    inner_name,
                    reader,
                    writer,
                    stats,
                    entry_size_hint,
                    depth,
                );
            }
        }

        // --- Structured / scanner processing ---

        // Try structured processing first, but only if the entry is
        // within the size cap and --force-text is not set.
        // Oversized entries fall through to the streaming scanner (M-3 fix).
        // Unknown size → allow (conservative).
        let within_size_cap = entry_size_hint.is_none_or(|sz| sz <= self.max_structured_size);

        if !self.force_text && within_size_cap {
            if let Some(profile) = self.find_profile(filename) {
                // Structured processors need the full content in memory. Read
                // at most one byte past the limit: an entry with no size hint
                // must not grow the heap without bound. One over the limit is
                // streamed instead, with the bytes already read put back in
                // front of the rest.
                let limit = self.max_structured_size;
                let mut content = Vec::new();
                (&mut *reader)
                    .take(limit + 1)
                    .read_to_end(&mut content)
                    .map_err(|e| {
                        SanitizeError::ArchiveError(format!("read entry '{filename}': {e}"))
                    })?;
                if content.len() as u64 > limit {
                    // Too big for the structured pass, but entropy detection
                    // can still run if the entry fits its own buffer.
                    return self
                        .scan_with_entropy_if_it_fits(filename, content, reader, writer, stats);
                }

                stats.total_input_bytes += content.len() as u64;

                // A parse error (e.g. binary content with a .yaml extension,
                // like macOS resource-fork ._* files) warns and falls through to
                // the scanner below, or fails the archive when strict.
                let pipeline = self.pipeline();
                let structured_base =
                    pipeline.structured_base(&content, filename).map_err(|e| {
                        SanitizeError::ArchiveError(format!(
                            "structured processing failed for entry '{filename}': {e}"
                        ))
                    })?;
                if let Some(crate::pipeline::StructuredOutput {
                    bytes: base,
                    field_edits,
                    mapped,
                }) = structured_base
                {
                    // Run the format-preserving scanner over the structured-redacted
                    // bytes to catch the same values in comments / unstructured
                    // regions. The values this entry's structured pass mapped
                    // are added as literal patterns so they are redacted even
                    // when the caller's scanner does not already carry them
                    // (library usage without a pre-discovery pass). Only this
                    // entry's own values: entries run in parallel, and values
                    // other entries add meanwhile must not change this output.
                    // With none to add, a cached scanner is reused to avoid
                    // rebuilding the automaton per entry.
                    let extra = pipeline.discovered_literals(&mapped);
                    let (output, mut scan_stats) = if extra.is_empty() {
                        self.structured_pass_scanner()?.scan_bytes(&base)?
                    } else {
                        self.scanner.for_structured_pass(extra)?.scan_bytes(&base)?
                    };
                    crate::pipeline::record_field_edits(&mut scan_stats, field_edits);
                    let output = self.apply_entropy(output, &mut scan_stats)?;
                    stats.structured_hits += 1;
                    stats.total_output_bytes += output.len() as u64;
                    stats.file_methods.insert(
                        filename.to_string(),
                        format!("structured+scan:{}", profile.processor),
                    );
                    stats
                        .file_scan_stats
                        .insert(filename.to_string(), scan_stats);
                    writer.write_all(&output).map_err(|e| {
                        SanitizeError::ArchiveError(format!("write entry '{filename}': {e}"))
                    })?;
                    return Ok(());
                }

                // Processor didn't match or failed — fall back to
                // scanner with the already-buffered content.
                let (output, mut scan_stats) = self.scanner.scan_bytes(&content)?;
                let output = self.apply_entropy(output, &mut scan_stats)?;
                stats.scanner_fallback += 1;
                stats.total_output_bytes += output.len() as u64;
                stats
                    .file_methods
                    .insert(filename.to_string(), "scanner".to_string());
                stats
                    .file_scan_stats
                    .insert(filename.to_string(), scan_stats);
                writer.write_all(&output).map_err(|e| {
                    SanitizeError::ArchiveError(format!("write entry '{filename}': {e}"))
                })?;
                return Ok(());
            }
        }

        // No profile (or entry too large) → streaming scanner.
        //
        // Entropy detection needs whole tokens, so it can't run on the
        // chunked stream. When configured, buffer any entry that fits the
        // cap, hinted or not; an entry the hint already puts over the cap
        // streams without it.
        if !self.entropy_configs.is_empty()
            && entry_size_hint.is_none_or(|sz| sz <= STRUCTURED_ENTRY_SIZE)
        {
            return self.scan_with_entropy_if_it_fits(filename, Vec::new(), reader, writer, stats);
        }

        // F-02 fix: stream directly from reader → scanner → writer
        // without buffering the full output.
        self.scan_streaming(filename, reader, writer, stats, OVER_ENTROPY_CAP)
    }

    /// Stream one entry through the scanner without buffering the full
    /// output: reader → scanner → writer, with input/output byte counting.
    /// Stream an entry through the pattern scanner. Entropy detection needs
    /// the whole entry in memory, so when it is on this reports the skip with
    /// `reason`, which says why the caller streamed instead of buffering.
    pub(super) fn scan_streaming(
        &self,
        filename: &str,
        reader: &mut dyn Read,
        writer: &mut dyn Write,
        stats: &mut ArchiveStats,
        reason: &str,
    ) -> Result<()> {
        self.pipeline().entropy_skipped(filename, reason)?;
        let mut counting_r = CountingReader::new(reader);
        let mut counting_w = CountingWriter::new(writer);
        let scan_stats = self.scanner.scan_reader(&mut counting_r, &mut counting_w)?;

        stats.scanner_fallback += 1;
        stats.total_input_bytes += counting_r.bytes_read();
        stats.total_output_bytes += counting_w.bytes_written();
        stats
            .file_methods
            .insert(filename.to_string(), "scanner".to_string());
        stats
            .file_scan_stats
            .insert(filename.to_string(), scan_stats);

        Ok(())
    }

    /// Sanitize a single-file gzip entry (`app.log.1.gz` — not `.tar.gz`,
    /// which the nested-archive path handles): decompress, sanitize the inner
    /// content under its real name so profiles and nested-archive detection
    /// still apply, and recompress.
    ///
    /// Running the byte-level scanner over compressed data — the previous
    /// behavior, kept for `--force-text` — can never match real plaintext but
    /// *can* false-positive on short literal patterns, corrupting the gzip
    /// stream. Entries that are too large to buffer or do not decode as gzip
    /// fall back to the raw streaming scanner: a broken stream must not leak
    /// plaintext hiding behind a gzip magic prefix.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sanitize_gz_entry(
        &self,
        filename: &str,
        inner_name: &str,
        reader: &mut dyn Read,
        writer: &mut dyn Write,
        stats: &mut ArchiveStats,
        entry_size_hint: Option<u64>,
        depth: u32,
    ) -> Result<()> {
        // Buffer the compressed bytes ourselves (not via read_bounded) so the
        // raw content is still available for the streaming fallback when the
        // entry is oversized or not actually gzip.
        let mut compressed = Vec::new();
        let oversized_hint = entry_size_hint.is_some_and(|sz| sz > STRUCTURED_ENTRY_SIZE);
        if !oversized_hint {
            reader
                .take(STRUCTURED_ENTRY_SIZE + 1)
                .read_to_end(&mut compressed)
                .map_err(|e| {
                    SanitizeError::ArchiveError(format!("read entry '{filename}': {e}"))
                })?;
        }
        if oversized_hint || compressed.len() as u64 > STRUCTURED_ENTRY_SIZE {
            let mut chained = io::Cursor::new(compressed).chain(reader);
            return self.scan_streaming(filename, &mut chained, writer, stats, OVER_ENTROPY_CAP);
        }

        // Bounded decode guards against decompression bombs; a decode failure
        // (bad magic, truncated stream, over-cap expansion) takes the raw
        // scanner fallback.
        let decoded = if compressed.starts_with(GZIP_MAGIC) {
            let mut dec = flate2::read::GzDecoder::new(&compressed[..]);
            read_bounded(&mut dec, STRUCTURED_ENTRY_SIZE, filename).ok()
        } else {
            None
        };
        let Some(decoded) = decoded else {
            // Not gzip after all: sanitize the raw bytes like any other entry.
            // They are already in memory, so entropy can still run.
            if !self.entropy_configs.is_empty() {
                return self.scan_content_with_entropy(filename, &compressed, writer, stats);
            }
            return self.scan_streaming(
                filename,
                &mut &compressed[..],
                writer,
                stats,
                OVER_ENTROPY_CAP,
            );
        };

        if depth >= self.max_depth {
            return Err(SanitizeError::RecursionDepthExceeded(format!(
                "compressed entry '{}' at depth {} exceeds maximum nesting depth of {}",
                filename, depth, self.max_depth,
            )));
        }

        stats.total_input_bytes += compressed.len() as u64;

        let mut enc = flate2::write::GzEncoder::new(&mut *writer, flate2::Compression::fast());
        let inner_len = decoded.len() as u64;
        self.sanitize_entry(
            inner_name,
            &mut &decoded[..],
            &mut enc,
            stats,
            Some(inner_len),
            depth + 1,
        )?;
        enc.finish().map_err(|e| {
            SanitizeError::ArchiveError(format!("recompress entry '{filename}': {e}"))
        })?;

        // Re-key the inner file's records under the on-archive entry name.
        let inner_method = stats
            .file_methods
            .remove(inner_name)
            .unwrap_or_else(|| "scanner".to_string());
        stats
            .file_methods
            .insert(filename.to_string(), format!("gzip:{inner_method}"));
        if let Some(ss) = stats.file_scan_stats.remove(inner_name) {
            stats.file_scan_stats.insert(filename.to_string(), ss);
        }
        Ok(())
    }

    /// Buffer the rest of an entry (after `prefix`, the bytes already read)
    /// up to the 256 MiB cap and scan it with entropy detection; an entry
    /// over the cap streams instead, with every byte already read put back
    /// in front of the rest.
    fn scan_with_entropy_if_it_fits(
        &self,
        filename: &str,
        mut content: Vec<u8>,
        reader: &mut dyn Read,
        writer: &mut dyn Write,
        stats: &mut ArchiveStats,
    ) -> Result<()> {
        if self.entropy_configs.is_empty() {
            let mut chained = io::Cursor::new(content).chain(reader);
            return self.scan_streaming(filename, &mut chained, writer, stats, OVER_ENTROPY_CAP);
        }
        let room = (STRUCTURED_ENTRY_SIZE + 1).saturating_sub(content.len() as u64);
        (&mut *reader)
            .take(room)
            .read_to_end(&mut content)
            .map_err(|e| SanitizeError::ArchiveError(format!("read entry '{filename}': {e}")))?;
        if content.len() as u64 > STRUCTURED_ENTRY_SIZE {
            let mut chained = io::Cursor::new(content).chain(reader);
            return self.scan_streaming(filename, &mut chained, writer, stats, OVER_ENTROPY_CAP);
        }
        self.scan_content_with_entropy(filename, &content, writer, stats)
    }

    /// Scanner + entropy pass over an entry already in memory.
    fn scan_content_with_entropy(
        &self,
        filename: &str,
        content: &[u8],
        writer: &mut dyn Write,
        stats: &mut ArchiveStats,
    ) -> Result<()> {
        let (output, mut scan_stats) = self.scanner.scan_bytes(content)?;
        let output = self.apply_entropy(output, &mut scan_stats)?;
        stats.scanner_fallback += 1;
        stats.total_input_bytes += content.len() as u64;
        stats.total_output_bytes += output.len() as u64;
        stats
            .file_methods
            .insert(filename.to_string(), "scanner".to_string());
        stats
            .file_scan_stats
            .insert(filename.to_string(), scan_stats);
        writer
            .write_all(&output)
            .map_err(|e| SanitizeError::ArchiveError(format!("write entry '{filename}': {e}")))
    }

    /// Handle a nested archive entry: validate depth/size, buffer, recurse,
    /// and write the sanitized output.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sanitize_nested_archive(
        &self,
        filename: &str,
        reader: &mut dyn Read,
        writer: &mut dyn Write,
        stats: &mut ArchiveStats,
        entry_size_hint: Option<u64>,
        nested_fmt: ArchiveFormat,
        depth: u32,
    ) -> Result<()> {
        if depth >= self.max_depth {
            return Err(SanitizeError::RecursionDepthExceeded(format!(
                "nested archive '{}' at depth {} exceeds maximum nesting depth of {}",
                filename, depth, self.max_depth,
            )));
        }

        // Buffer the nested archive (always bounded by STRUCTURED_ENTRY_SIZE).
        // The size hint (from a zip central-directory entry) is checked first for
        // a fast early rejection; the bounded read enforces the cap even when the
        // hint is absent (e.g. some tar entries) to prevent unbounded heap growth.
        if let Some(sz) = entry_size_hint {
            if sz > STRUCTURED_ENTRY_SIZE {
                return Err(SanitizeError::ArchiveError(format!(
                    "nested archive '{}' is too large ({} bytes, limit {} bytes)",
                    filename, sz, STRUCTURED_ENTRY_SIZE,
                )));
            }
        }

        let content = read_bounded(reader, STRUCTURED_ENTRY_SIZE, filename)?;
        stats.total_input_bytes += content.len() as u64;

        // Recurse into the nested archive.
        let mut output_buf: Vec<u8> = Vec::new();
        let child_stats = match nested_fmt {
            ArchiveFormat::Tar => {
                self.process_tar_at_depth(&content[..], &mut output_buf, depth + 1)?
            }
            ArchiveFormat::TarGz => {
                self.process_tar_gz_at_depth(&content[..], &mut output_buf, depth + 1)?
            }
            ArchiveFormat::Zip => {
                let reader = io::Cursor::new(&content);
                let mut writer = io::Cursor::new(Vec::new());
                let s = self.process_zip_at_depth(reader, &mut writer, depth + 1)?;
                output_buf = writer.into_inner();
                s
            }
            ArchiveFormat::Gz => unreachable!(
                "single-file gzip entries are routed to sanitize_gz_entry by sanitize_entry"
            ),
        };

        stats.nested_archives += 1;
        stats.merge(&child_stats);
        stats.total_output_bytes += output_buf.len() as u64;
        let fmt_name = match nested_fmt {
            ArchiveFormat::Tar => "tar",
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Gz => "gz",
        };
        stats
            .file_methods
            .insert(filename.to_string(), format!("nested:{fmt_name}"));
        writer.write_all(&output_buf).map_err(|e| {
            SanitizeError::ArchiveError(format!("write nested archive '{filename}': {e}"))
        })?;
        Ok(())
    }
}
