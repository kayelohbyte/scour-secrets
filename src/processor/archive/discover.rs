//! Profile discovery passes (two-phase support).

use super::{read_bounded, sanitize_zip_entry_name, strip_gz_suffix, ArchiveProcessor};
use crate::error::{Result, SanitizeError};
use crate::processor::limits::STRUCTURED_ENTRY_SIZE;
use std::io::{Read, Seek};

impl ArchiveProcessor {
    // -----------------------------------------------------------------------
    // Profile discovery passes (two-phase support)
    // -----------------------------------------------------------------------
    //
    // These methods perform a read-only pre-pass over an archive, running the
    // structured processor on every profile-matched entry and discarding the
    // output.  The side-effect is that `self.store` is populated with the
    // original→replacement mappings for those fields, so a subsequent call to
    // `build_augmented_scanner` can inject those values as literals into the
    // scanner used for the real processing pass.

    /// Run the structured processor on every profile-matched entry in a
    /// `.tar` archive, recording replacements into the store.  Output is
    /// discarded; the archive is not modified.
    ///
    /// # Errors
    ///
    /// Returns an error if the archive cannot be read or an entry cannot be processed.
    pub fn discover_profiles_tar<R: Read>(&self, reader: R) -> Result<()> {
        if self.profiles.is_empty() {
            return Ok(());
        }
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
            let Some(profile) = self.find_profile(&path) else {
                continue;
            };
            let content = match read_bounded(&mut entry, STRUCTURED_ENTRY_SIZE, &path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(path = %path, error = %e, "discovery: skipping oversized entry");
                    continue;
                }
            };
            if let Err(e) = self.registry.process(&content, profile, &self.store) {
                tracing::warn!(path = %path, error = %e, "discovery: structured processor failed; partial mappings may persist");
            }
        }
        Ok(())
    }

    /// Run the structured processor on every profile-matched entry in a
    /// `.tar.gz` archive, recording replacements into the store.  Output is
    /// discarded; the archive is not modified.
    ///
    /// # Errors
    ///
    /// Returns an error if the archive cannot be read or an entry cannot be processed.
    pub fn discover_profiles_tar_gz<R: Read>(&self, reader: R) -> Result<()> {
        let gz = flate2::read::GzDecoder::new(reader);
        self.discover_profiles_tar(gz)
    }

    /// Run the structured processor on every profile-matched entry in a
    /// `.zip` archive, recording replacements into the store.  Output is
    /// discarded; the archive is not modified.
    ///
    /// # Errors
    ///
    /// Returns an error if the archive cannot be read or an entry cannot be processed.
    pub fn discover_profiles_zip<R: Read + Seek>(&self, reader: R) -> Result<()> {
        if self.profiles.is_empty() {
            return Ok(());
        }
        let mut zip = zip::ZipArchive::new(reader)
            .map_err(|e| SanitizeError::ArchiveError(format!("open zip for discovery: {e}")))?;
        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| SanitizeError::ArchiveError(format!("zip entry {i}: {e}")))?;
            if entry.is_dir() {
                continue;
            }
            let name = sanitize_zip_entry_name(entry.name());
            let Some(profile) = self.find_profile(&name) else {
                continue;
            };
            let content = match read_bounded(&mut entry, STRUCTURED_ENTRY_SIZE, &name) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(name = %name, error = %e, "discovery: skipping oversized entry");
                    continue;
                }
            };
            if let Err(e) = self.registry.process(&content, profile, &self.store) {
                tracing::warn!(name = %name, error = %e, "discovery: structured processor failed; partial mappings may persist");
            }
        }
        Ok(())
    }

    /// Run the structured processor on a profile-matched standalone `.gz`
    /// file's decompressed content, recording replacements into the store.
    /// Output is discarded; the file is not modified.
    ///
    /// `name` should be the file's base name — the inner name derived from it
    /// (`config.json.gz` → `config.json`) drives profile matching exactly like
    /// a `.gz` entry inside an archive. Content that does not decode as gzip
    /// is skipped; the processing pass takes the raw-scanner fallback for it.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read.
    pub fn discover_profiles_gz<R: Read>(&self, name: &str, reader: R) -> Result<()> {
        if self.profiles.is_empty() {
            return Ok(());
        }
        let Some(inner_name) = strip_gz_suffix(name) else {
            return Ok(());
        };
        let Some(profile) = self.find_profile(inner_name) else {
            return Ok(());
        };
        let mut dec = flate2::read::GzDecoder::new(reader);
        let content = match read_bounded(&mut dec, STRUCTURED_ENTRY_SIZE, name) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(name = %name, error = %e, "discovery: skipping undecodable or oversized gzip file");
                return Ok(());
            }
        };
        if let Err(e) = self.registry.process(&content, profile, &self.store) {
            tracing::warn!(name = %name, error = %e, "discovery: structured processor failed; partial mappings may persist");
        }
        Ok(())
    }
}
