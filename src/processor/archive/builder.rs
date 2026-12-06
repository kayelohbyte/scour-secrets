//! Constructing an [`ArchiveProcessor`] and its builder options.

use super::{ArchiveFilter, ArchiveProcessor, ArchiveProgressCallback, EntryCallback};
use crate::entropy::EntropyConfig;
use crate::error::Result;
use crate::processor::limits::{
    DEFAULT_ARCHIVE_DEPTH, MAX_ARCHIVE_DEPTH, PARALLEL_ENTRY_THRESHOLD, STRUCTURED_ENTRY_SIZE,
};
use crate::processor::profile::FileTypeProfile;
use crate::processor::registry::ProcessorRegistry;
use crate::scanner::StreamScanner;
use crate::store::MappingStore;
use std::sync::{Arc, OnceLock};

impl ArchiveProcessor {
    /// Create a new archive processor.
    ///
    /// # Arguments
    ///
    /// - `registry` — structured processor registry.
    /// - `scanner` — streaming scanner for fallback.
    /// - `store` — shared mapping store for one-way dedup replacements.
    /// - `profiles` — file-type profiles for structured matching.
    pub fn new(
        registry: Arc<ProcessorRegistry>,
        scanner: Arc<StreamScanner>,
        store: Arc<MappingStore>,
        profiles: Vec<FileTypeProfile>,
    ) -> Self {
        Self {
            registry,
            scanner,
            store,
            profiles,
            fallback_profiles: Vec::new(),
            max_depth: DEFAULT_ARCHIVE_DEPTH,
            progress_callback: None,
            parallel_threshold: PARALLEL_ENTRY_THRESHOLD,
            filter: ArchiveFilter::default(),
            force_text: false,
            entry_callback: None,
            entropy_configs: Vec::new(),
            structured_scanner: OnceLock::new(),
            strict: false,
            max_structured_size: STRUCTURED_ENTRY_SIZE,
        }
    }

    /// Format-preserving scanner for structured entries, built lazily from
    /// `self.scanner` with structure-corrupting key/value patterns removed (see
    /// [`StreamScanner::for_structured_pass`]). Applied to an entry's **original**
    /// bytes so comments, key order, and whitespace are preserved while
    /// discovered field values and non-structural patterns are still redacted.
    pub(super) fn structured_pass_scanner(&self) -> Result<&Arc<StreamScanner>> {
        if let Some(scanner) = self.structured_scanner.get() {
            return Ok(scanner);
        }
        let built = Arc::new(self.scanner.for_structured_pass(Vec::new())?);
        // A racing thread may have set it first; either value is equivalent.
        let _ = self.structured_scanner.set(built);
        Ok(self
            .structured_scanner
            .get()
            .expect("structured scanner was just set"))
    }

    /// Profiles for entries that no configured profile matches, typically
    /// [`FileTypeProfile::builtin_fallbacks`]. They shape only the output of
    /// such entries; discovery uses the configured profiles alone.
    #[must_use]
    pub fn with_fallback_profiles(mut self, profiles: Vec<FileTypeProfile>) -> Self {
        self.fallback_profiles = profiles;
        self
    }

    /// Override the maximum nesting depth for recursive archive
    /// processing.
    ///
    /// The default is [`DEFAULT_ARCHIVE_DEPTH`] (5). Values above
    /// 10 are clamped.
    #[must_use]
    pub fn with_max_depth(mut self, depth: u32) -> Self {
        self.max_depth = depth.min(MAX_ARCHIVE_DEPTH);
        self
    }

    /// Override the minimum entry count required to enable parallel
    /// entry sanitization. Set to `usize::MAX` to disable parallelism
    /// entirely for this processor instance (e.g. when outer file-level
    /// parallelism is already saturating the thread budget).
    #[must_use]
    pub fn with_parallel_threshold(mut self, threshold: usize) -> Self {
        self.parallel_threshold = threshold;
        self
    }

    /// Register a per-entry archive progress callback.
    #[must_use]
    pub fn with_progress_callback(mut self, callback: ArchiveProgressCallback) -> Self {
        self.progress_callback = Some(callback);
        self
    }

    /// Apply an [`ArchiveFilter`] that controls which file entries are
    /// included in the output archive.
    ///
    /// Entries that do not pass the filter are **removed** from the
    /// output entirely. Directory / symlink entries are never filtered.
    #[must_use]
    pub fn with_filter(mut self, filter: ArchiveFilter) -> Self {
        self.filter = filter;
        self
    }

    /// When set, bypass all structured processors and use only the
    /// streaming scanner for every archive entry.
    ///
    /// Trades format preservation for maximum sanitization coverage.
    /// Useful when the user is uncertain about field rules or wants a
    /// belt-and-suspenders guarantee that every byte is scanned.
    #[must_use]
    pub fn with_force_text(mut self, force_text: bool) -> Self {
        self.force_text = force_text;
        self
    }

    /// Register a callback that is invoked with `(entry_name, sanitized_bytes)`
    /// after each regular file entry is fully processed.
    #[must_use]
    pub fn with_entry_callback(mut self, callback: EntryCallback) -> Self {
        self.entry_callback = Some(callback);
        self
    }

    /// Apply entropy-detection configs to every file entry after the pattern
    /// pass, so `kind: entropy` rules and `--entropy-threshold` behave inside
    /// archives exactly as they do for directly-processed files.
    #[must_use]
    pub fn with_entropy_configs(mut self, configs: Vec<EntropyConfig>) -> Self {
        self.entropy_configs = configs;
        self
    }

    /// Fail on the first structured-processing error in an entry (a
    /// profile-matched entry that does not parse) instead of logging a
    /// warning and sanitizing it with the plain scanner.
    #[must_use]
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Largest entry, in bytes, handed to a structured processor. Larger
    /// entries stream through the scanner. Values above the
    /// 256 MiB in-memory cap are clamped to it.
    #[must_use]
    pub fn with_max_structured_size(mut self, bytes: u64) -> Self {
        self.max_structured_size = bytes.min(STRUCTURED_ENTRY_SIZE);
        self
    }
}
