//! Profile discovery passes (two-phase support).
//!
//! These methods perform a read-only pre-pass over an archive, running the
//! structured pass on every profile-matched entry and discarding the output.
//! The side effect is that the store is populated with the field values
//! those entries hold, so a scanner built afterwards can redact the same
//! values in every other file of the run.
//!
//! Discovery visits entries the way the processing pass does: `.gz` entries
//! are decompressed and matched under their inner name, nested archives are
//! descended into, and each profile-matched entry goes through
//! [`ContentPipeline::discover`](crate::pipeline::ContentPipeline::discover),
//! the same structured pass the output uses.

use super::{
    nested_archive_format, read_bounded, sanitize_zip_entry_name, strip_gz_suffix, ArchiveFormat,
    ArchiveProcessor, GZIP_MAGIC,
};
use crate::error::{Result, SanitizeError};
use crate::processor::limits::STRUCTURED_ENTRY_SIZE;
use std::io::{self, Read, Seek};

impl ArchiveProcessor {
    /// Run the structured pass on every profile-matched entry in a `.tar`
    /// archive, recording field values into the store. Output is discarded;
    /// the archive is not modified.
    ///
    /// # Errors
    ///
    /// Returns an error if the archive cannot be read, or, with
    /// [`with_strict`](Self::with_strict), if a profile-matched entry fails
    /// structured processing.
    pub fn discover_profiles_tar<R: Read>(&self, reader: R) -> Result<()> {
        if self.profiles.is_empty() {
            return Ok(());
        }
        self.discover_tar_at_depth(reader, 0)
    }

    /// Run the structured pass on every profile-matched entry in a `.tar.gz`
    /// archive, recording field values into the store. Output is discarded;
    /// the archive is not modified.
    ///
    /// # Errors
    ///
    /// As [`discover_profiles_tar`](Self::discover_profiles_tar).
    pub fn discover_profiles_tar_gz<R: Read>(&self, reader: R) -> Result<()> {
        self.discover_profiles_tar(flate2::read::GzDecoder::new(reader))
    }

    /// Run the structured pass on every profile-matched entry in a `.zip`
    /// archive, recording field values into the store. Output is discarded;
    /// the archive is not modified.
    ///
    /// # Errors
    ///
    /// As [`discover_profiles_tar`](Self::discover_profiles_tar).
    pub fn discover_profiles_zip<R: Read + Seek>(&self, reader: R) -> Result<()> {
        if self.profiles.is_empty() {
            return Ok(());
        }
        self.discover_zip_at_depth(reader, 0)
    }

    /// Run the structured pass on a profile-matched standalone `.gz` file's
    /// decompressed content, recording field values into the store. Output
    /// is discarded; the file is not modified.
    ///
    /// `name` should be the file's base name — the inner name derived from it
    /// (`config.json.gz` → `config.json`) drives profile matching exactly like
    /// a `.gz` entry inside an archive. Content that does not decode as gzip
    /// is skipped; the processing pass takes the raw-scanner fallback for it.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, or, with
    /// [`with_strict`](Self::with_strict), if structured processing fails.
    pub fn discover_profiles_gz<R: Read>(&self, name: &str, mut reader: R) -> Result<()> {
        if self.profiles.is_empty() || strip_gz_suffix(name).is_none() {
            return Ok(());
        }
        self.discover_entry(name, &mut reader, None, 0)
    }

    fn discover_tar_at_depth<R: Read>(&self, reader: R, depth: u32) -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        let entries = archive
            .entries()
            .map_err(|e| SanitizeError::ArchiveError(format!("discover tar entries: {e}")))?;
        for entry_result in entries {
            let mut entry = entry_result
                .map_err(|e| SanitizeError::ArchiveError(format!("discover tar entry: {e}")))?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry
                .path()
                .map_err(|e| SanitizeError::ArchiveError(format!("entry path: {e}")))?
                .to_string_lossy()
                .to_string();
            let hint = entry.header().size().ok();
            self.discover_entry(&path, &mut entry, hint, depth)?;
        }
        Ok(())
    }

    fn discover_zip_at_depth<R: Read + Seek>(&self, reader: R, depth: u32) -> Result<()> {
        let mut zip = zip::ZipArchive::new(reader)
            .map_err(|e| SanitizeError::ArchiveError(format!("open zip for discovery: {e}")))?;
        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| SanitizeError::ArchiveError(format!("zip entry {i}: {e}")))?;
            if entry.is_dir() {
                continue;
            }
            let name = sanitize_zip_entry_name(&entry.name().map_err(|_| {
                SanitizeError::ArchiveError(format!("zip entry {i}: unreadable name"))
            })?);
            let hint = Some(entry.size());
            self.discover_entry(&name, &mut entry, hint, depth)?;
        }
        Ok(())
    }

    /// Discover one entry, routed like
    /// [`sanitize_entry`](Self::sanitize_entry): nested archives are
    /// descended into, `.gz` entries are decompressed and discovered under
    /// their inner name, and anything else goes through the shared
    /// structured pass when a profile matches.
    ///
    /// Entries the processing pass would not parse (too deep, too large,
    /// undecodable, `--force-text`) are skipped: they contribute no values
    /// there either, and the processing pass reports any error they cause.
    fn discover_entry(
        &self,
        name: &str,
        reader: &mut dyn Read,
        size_hint: Option<u64>,
        depth: u32,
    ) -> Result<()> {
        if let Some(fmt) = nested_archive_format(name) {
            if depth >= self.max_depth || size_hint.is_some_and(|s| s > STRUCTURED_ENTRY_SIZE) {
                return Ok(());
            }
            let Some(content) = bounded_or_skip(reader, STRUCTURED_ENTRY_SIZE, name) else {
                return Ok(());
            };
            return match fmt {
                ArchiveFormat::Tar => self.discover_tar_at_depth(&content[..], depth + 1),
                ArchiveFormat::TarGz => self
                    .discover_tar_at_depth(flate2::read::GzDecoder::new(&content[..]), depth + 1),
                ArchiveFormat::Zip => {
                    self.discover_zip_at_depth(io::Cursor::new(&content[..]), depth + 1)
                }
                ArchiveFormat::Gz => unreachable!("nested_archive_format excludes single-file gz"),
            };
        }

        if self.force_text {
            return Ok(());
        }

        if let Some(inner_name) = strip_gz_suffix(name) {
            if depth >= self.max_depth || size_hint.is_some_and(|s| s > STRUCTURED_ENTRY_SIZE) {
                return Ok(());
            }
            let Some(compressed) = bounded_or_skip(reader, STRUCTURED_ENTRY_SIZE, name) else {
                return Ok(());
            };
            if !compressed.starts_with(GZIP_MAGIC) {
                return Ok(());
            }
            let mut dec = flate2::read::GzDecoder::new(&compressed[..]);
            let Some(decoded) = bounded_or_skip(&mut dec, STRUCTURED_ENTRY_SIZE, name) else {
                return Ok(());
            };
            let len = decoded.len() as u64;
            return self.discover_entry(inner_name, &mut &decoded[..], Some(len), depth + 1);
        }

        if self.pipeline().profile_for(name).is_none()
            || size_hint.is_some_and(|s| s > self.max_structured_size)
        {
            return Ok(());
        }
        let Some(content) = bounded_or_skip(reader, self.max_structured_size, name) else {
            return Ok(());
        };
        self.pipeline()
            .discover(&content, name)
            .map_err(|e| {
                SanitizeError::ArchiveError(format!(
                    "structured discovery failed for entry '{name}': {e}"
                ))
            })
            .map(|_| ())
    }
}

/// [`read_bounded`], logging and returning `None` when the content is over
/// the limit or unreadable: discovery skips such entries.
fn bounded_or_skip(reader: &mut dyn Read, limit: u64, name: &str) -> Option<Vec<u8>> {
    match read_bounded(reader, limit, name) {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!(name = %name, error = %e, "discovery: skipping entry");
            None
        }
    }
}
