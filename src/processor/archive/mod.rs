//! Archive processor for sanitizing files inside `.zip`, `.tar`, and `.tar.gz` archives.
//!
//! # Architecture
//!
//! ```text
//! ┌───────────────────────┐
//! │  Archive (zip/tar/gz) │
//! └────────┬──────────────┘
//!          │  for each entry
//!          ▼
//! ┌─────────────────────────────────────────────┐
//! │  1. Match entry filename → FileTypeProfile  │
//! │  2. Try ProcessorRegistry (structured)      │
//! │  3. Fallback: StreamScanner (streaming)     │
//! └────────┬────────────────────────────────────┘
//!          │  sanitized bytes
//!          ▼
//! ┌───────────────────────┐
//! │  Rebuilt archive       │
//! │  (same format, meta   │
//! │   preserved)          │
//! └───────────────────────┘
//! ```
//!
//! # Memory Efficiency
//!
//! Archives are processed **entry-by-entry**. Each entry is piped
//! through either a structured processor (which must buffer the full
//! entry) or the [`StreamScanner`]
//! (which processes in configurable chunks). This means the maximum
//! memory footprint is proportional to the largest *single entry*
//! that uses a structured processor. Files without a profile match
//! are streamed through the scanner without buffering the whole entry.
//!
//! For very large individual files inside archives, the streaming
//! scanner path keeps only `chunk_size + overlap_size` bytes in memory.
//!
//! # Thread Safety
//!
//! [`ArchiveProcessor`] is `Send + Sync`. The underlying
//! [`MappingStore`] provides lock-free
//! reads for dedup consistency.
//!
//! # Metadata Preservation
//!
//! - **Tar**: modification time, permissions (mode), uid/gid, and
//!   username/groupname are copied from the source entry.
//! - **Zip**: modification time, compression method, and unix
//!   permissions are preserved.
//! - Symlinks, directories, and other non-regular entries are passed
//!   through with their content unchanged; entry names are sanitized
//!   against path traversal like file entries, and names/link targets
//!   longer than the 100-byte ustar field are preserved via GNU
//!   long-name extensions.

use crate::error::{Result, SanitizeError};
use crate::processor::profile::FileTypeProfile;
use crate::processor::registry::ProcessorRegistry;
use crate::scanner::StreamScanner;
use crate::store::MappingStore;

/// Strip path traversal components from an archive entry path before writing output.
///
/// Removes: leading `/`, `./`, `../`, and Windows drive-letter prefixes (`C:`).
/// The result is always a relative path with no upward traversal. An empty
/// result is replaced with `"_"` to avoid writing an entry with a blank name.
/// Backslashes are normalised to forward slashes (handles Windows-style zip entries).
fn sanitize_archive_entry_name(name: &str) -> String {
    let name = name.replace('\\', "/");
    let name = name.trim_start_matches('/');
    let safe: Vec<&str> = name
        .split('/')
        .filter(|s| {
            if s.is_empty() || *s == "." || *s == ".." {
                return false;
            }
            // Strip Windows drive-letter prefixes ("C:", "D:", etc.) to prevent
            // zip-slip path-traversal when the output is extracted on Windows.
            if s.len() == 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
                return false;
            }
            true
        })
        .collect();
    let result = safe.join("/");
    if result.is_empty() {
        "_".to_string()
    } else {
        result
    }
}

#[inline]
fn sanitize_zip_entry_name(name: &str) -> String {
    sanitize_archive_entry_name(name)
}

#[inline]
fn sanitize_tar_entry_name(name: &str) -> String {
    sanitize_archive_entry_name(name)
}

use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Append one entry to a tar builder, preserving names longer than the
/// 100-byte ustar header field.
///
/// `Header::set_path` fails (or a cloned header silently keeps a truncated
/// name) for long paths; `append_data`/`append_link` emit GNU long-name
/// extension records instead. The entry path is sanitized against traversal;
/// a trailing `/` (directory convention) is preserved.
fn append_tar_entry<W: Write>(
    builder: &mut tar::Builder<W>,
    mut header: tar::Header,
    path: &str,
    link_target: Option<&Path>,
    data: &[u8],
) -> Result<()> {
    let mut safe_path = sanitize_tar_entry_name(path);
    if path.ends_with('/') && !safe_path.ends_with('/') {
        safe_path.push('/');
    }
    let entry_type = header.entry_type();
    if entry_type.is_symlink() || entry_type.is_hard_link() {
        if let Some(target) = link_target {
            return builder
                .append_link(&mut header, &safe_path, target)
                .map_err(|e| {
                    SanitizeError::ArchiveError(format!("append link '{safe_path}': {e}"))
                });
        }
    }
    header.set_size(data.len() as u64);
    builder
        .append_data(&mut header, &safe_path, data)
        .map_err(|e| SanitizeError::ArchiveError(format!("append '{safe_path}': {e}")))
}

use crate::entropy::EntropyConfig;

/// Gzip stream magic bytes (RFC 1952).
const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b];

/// Inner filename for a single-file gzip entry: `logs/app.log.1.gz` →
/// `logs/app.log.1`. Returns `None` for non-`.gz` names and for `.tar.gz` /
/// `.tgz`, which are whole archives handled by the nested-archive path.
fn strip_gz_suffix(filename: &str) -> Option<&str> {
    let lower = filename.to_ascii_lowercase();
    if lower.strip_suffix(".tar.gz").is_some() || lower.strip_suffix(".tgz").is_some() {
        return None;
    }
    let stem_len = lower.strip_suffix(".gz")?.len();
    (stem_len > 0).then(|| &filename[..stem_len])
}

/// Archive formats that route to `sanitize_nested_archive`. Single-file gzip
/// (`ArchiveFormat::Gz`) is excluded: the dedicated branch in `sanitize_entry`
/// decompresses it under its inner name and honors `--force-text`.
fn nested_archive_format(filename: &str) -> Option<ArchiveFormat> {
    ArchiveFormat::from_path(filename).filter(|f| *f != ArchiveFormat::Gz)
}

/// Read up to `limit` bytes from `reader` into a `Vec<u8>`.
///
/// Returns an error if the reader yields more than `limit` bytes, preventing
/// unbounded heap growth from crafted archive entries.
fn read_bounded(reader: &mut dyn Read, limit: u64, label: &str) -> Result<Vec<u8>> {
    let mut content = Vec::new();
    // Read one byte beyond the limit so we can detect over-sized entries.
    reader
        .take(limit + 1)
        .read_to_end(&mut content)
        .map_err(|e| SanitizeError::ArchiveError(format!("read '{label}': {e}")))?;
    if content.len() as u64 > limit {
        return Err(SanitizeError::ArchiveError(format!(
            "entry '{label}' exceeds the {limit}-byte size limit",
        )));
    }
    Ok(content)
}

// ---------------------------------------------------------------------------
// Archive format enum
// ---------------------------------------------------------------------------

/// Per-entry result from parallel archive processing: `(source_index, sanitized_bytes_and_stats)`.
type ParEntryResult = (usize, Result<(Vec<u8>, ArchiveStats)>);

/// Callback invoked with `(entry_name, sanitized_bytes)` after each file entry
/// inside an archive is processed. Used by callers that need to inspect the
/// sanitized content without buffering the entire archive (e.g. log context
/// extraction).
pub type EntryCallback = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

mod builder;
mod discover;
mod entry;
mod filter;
mod gz;
mod stats;
mod tar_format;
#[cfg(test)]
mod tests;
mod zip_format;

pub use filter::ArchiveFilter;
use stats::ArchiveProgressCallback;
pub use stats::{ArchiveProgress, ArchiveStats};

// ---------------------------------------------------------------------------
// Archive format enum
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveFormat {
    /// `.zip` archive.
    Zip,
    /// Uncompressed `.tar` archive.
    Tar,
    /// Gzip-compressed `.tar.gz` / `.tgz` archive.
    TarGz,
    /// Standalone single-file gzip stream (`.gz` that is not `.tar.gz` / `.tgz`).
    Gz,
}

impl ArchiveFormat {
    /// Detect archive format from a file path / extension.
    ///
    /// Returns `None` for unrecognised extensions.
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".tar.gz")
            || std::path::Path::new(&lower)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tgz"))
        {
            Some(Self::TarGz)
        } else if std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
        {
            Some(Self::Tar)
        } else if std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
        {
            Some(Self::Zip)
        } else if strip_gz_suffix(&lower).is_some() {
            Some(Self::Gz)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// ArchiveProcessor
// ---------------------------------------------------------------------------

/// Processes archives by sanitizing each contained file and rebuilding
/// the archive with the same format and preserved metadata.
///
/// # Usage
///
/// ```rust,no_run
/// use scour_secrets::processor::archive::{ArchiveProcessor, ArchiveFormat};
/// use scour_secrets::processor::registry::ProcessorRegistry;
/// use scour_secrets::scanner::{StreamScanner, ScanPattern, ScanConfig};
/// use scour_secrets::generator::HmacGenerator;
/// use scour_secrets::store::MappingStore;
/// use scour_secrets::category::Category;
/// use std::sync::Arc;
///
/// let gen = Arc::new(HmacGenerator::new([42u8; 32]));
/// let store = Arc::new(MappingStore::new(gen, None));
/// let patterns = vec![
///     ScanPattern::from_regex(r"secret\w+", Category::Custom("secret".into()), "secrets").unwrap(),
/// ];
/// let scanner = Arc::new(
///     StreamScanner::new(patterns, Arc::clone(&store), ScanConfig::default()).unwrap(),
/// );
/// let registry = Arc::new(ProcessorRegistry::with_builtins());
///
/// let archive_proc = ArchiveProcessor::new(registry, scanner, store, vec![]);
/// ```
pub struct ArchiveProcessor {
    /// Registry of structured processors.
    registry: Arc<ProcessorRegistry>,
    /// Streaming scanner for fallback processing.
    scanner: Arc<StreamScanner>,
    /// Shared mapping store (one-way replacements).
    store: Arc<MappingStore>,
    /// File-type profiles for structured processor matching.
    profiles: Vec<FileTypeProfile>,
    /// Profiles for entries no configured profile matches; output only,
    /// never discovery. See `ContentPipeline::fallback_profiles`.
    fallback_profiles: Vec<FileTypeProfile>,
    /// Maximum nesting depth for recursive archive processing.
    max_depth: u32,
    /// Optional callback for per-entry progress updates.
    progress_callback: Option<ArchiveProgressCallback>,
    /// Minimum number of file entries required to enable parallel entry
    /// sanitization. Default: [`PARALLEL_ENTRY_THRESHOLD`](crate::processor::limits::PARALLEL_ENTRY_THRESHOLD).
    parallel_threshold: usize,
    /// Entry-level filter controlling which paths are included in the
    /// output archive. Default: empty (pass all entries).
    filter: ArchiveFilter,
    /// When true, bypass all structured processors and use only the
    /// streaming scanner for every entry. Trades format preservation
    /// for maximum sanitization coverage.
    force_text: bool,
    /// Optional callback invoked with `(entry_name, sanitized_bytes)` after
    /// each file entry is processed. Only called for regular file entries.
    entry_callback: Option<EntryCallback>,
    /// Entropy-detection configs applied to each file entry's output after
    /// the pattern pass (placeholders are low-entropy, so no double-fire).
    /// Empty by default. When non-empty, entries that would otherwise stream
    /// are buffered (bounded by [`STRUCTURED_ENTRY_SIZE`](crate::processor::limits::STRUCTURED_ENTRY_SIZE)); over-cap entries
    /// fall back to streaming without entropy detection.
    entropy_configs: Vec<EntropyConfig>,
    /// Lazily-built format-preserving scanner for structured entries: the
    /// scanner with structure-corrupting key/value patterns stripped. Built
    /// once on first use and reused across entries (and threads).
    structured_scanner: OnceLock<Arc<StreamScanner>>,
    /// Fail the archive on a structured-processing error instead of warning
    /// and falling back to the plain scanner. Default: false.
    strict: bool,
    /// Largest entry (by size hint) given to a structured processor; larger
    /// entries stream through the scanner. Default:
    /// [`STRUCTURED_ENTRY_SIZE`](crate::processor::limits::STRUCTURED_ENTRY_SIZE).
    max_structured_size: u64,
}

impl ArchiveProcessor {
    // -----------------------------------------------------------------------
    // Format-aware dispatch
    // -----------------------------------------------------------------------

    /// Auto-detect the archive format and process accordingly.
    ///
    /// For zip archives the reader must additionally implement `Seek`.
    /// This method accepts `Read + Seek` to cover all formats uniformly.
    /// Tar and tar.gz do not require seeking, but the bound is imposed
    /// for a single entry point.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::ArchiveError`] on I/O failures or
    /// [`SanitizeError::RecursionDepthExceeded`] for nested archives.
    pub fn process<R: Read + Seek, W: Write + Seek>(
        &self,
        reader: R,
        writer: W,
        format: ArchiveFormat,
    ) -> Result<ArchiveStats> {
        match format {
            ArchiveFormat::Zip => self.process_zip(reader, writer),
            ArchiveFormat::Tar => self.process_tar(reader, writer),
            ArchiveFormat::TarGz => self.process_tar_gz(reader, writer),
            // No file name is available here, so the inner name cannot drive
            // structured-format detection — prefer `process_gz` with the real
            // file name for standalone gzip inputs.
            ArchiveFormat::Gz => self.process_gz("input.gz", reader, writer),
        }
    }
}

// ---------------------------------------------------------------------------
// Counting reader wrapper (for input byte tracking)
// ---------------------------------------------------------------------------

/// A thin wrapper around a reader that counts bytes read.
struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    count: u64,
}

impl<'a> CountingReader<'a> {
    fn new(inner: &'a mut dyn Read) -> Self {
        Self { inner, count: 0 }
    }

    fn bytes_read(&self) -> u64 {
        self.count
    }
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

/// A thin wrapper around a writer that counts bytes written (F-02 fix).
struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    count: u64,
}

impl<'a> CountingWriter<'a> {
    fn new(inner: &'a mut dyn Write) -> Self {
        Self { inner, count: 0 }
    }

    fn bytes_written(&self) -> u64 {
        self.count
    }
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
