//! Server configuration, read once from the environment at startup.

use std::path::PathBuf;
use std::time::Duration;

/// Default `--max-archive-depth` (matches the CLI default).
const DEFAULT_MAX_ARCHIVE_DEPTH: u32 = 5;
/// Default per-call inline content limit (512 KiB).
const DEFAULT_MAX_CONTENT_BYTES: usize = 524_288;
/// Default per-call subprocess timeout.
const DEFAULT_TIMEOUT_MS: u64 = 60_000;

/// Environment-derived server settings.
#[derive(Debug)]
pub(crate) struct Config {
    /// The binary every tool call runs (this executable).
    pub(crate) bin: PathBuf,
    /// `SCOUR_SECRETS_MCP_MAX_CONTENT_BYTES`.
    pub(crate) max_content_bytes: usize,
    /// `SCOUR_SECRETS_MCP_MAX_ARCHIVE_DEPTH`.
    pub(crate) max_archive_depth: u32,
    /// `SCOUR_SECRETS_MCP_TIMEOUT_MS`.
    pub(crate) timeout: Duration,
    /// `SCOUR_SECRETS_MCP_THREADS`, re-serialised as a decimal integer.
    pub(crate) threads: Option<u32>,
    /// `SCOUR_SECRETS_SECRETS_DIR`, symlinks resolved: the namespace base
    /// and the root the `files` guard protects.
    pub(crate) secrets_dir_resolved: Option<PathBuf>,
    /// `SCOUR_SECRETS_MCP_FILES_DENYLIST`, compiled.
    pub(crate) files_denylist: Vec<glob::Pattern>,
}

/// Parse a positive integer; anything else (unset, NaN, zero, negative)
/// falls back to `fallback`.
fn positive<T: std::str::FromStr + PartialOrd + Default>(raw: Option<String>, fallback: T) -> T {
    raw.and_then(|r| r.trim().parse::<T>().ok())
        .filter(|n| *n > T::default())
        .unwrap_or(fallback)
}

impl Config {
    /// Read the configuration from the process environment.
    ///
    /// # Errors
    ///
    /// Fails when this executable's path cannot be determined, or when a
    /// denylist pattern does not compile.
    pub(crate) fn from_env() -> Result<Self, String> {
        let bin = std::env::current_exe()
            .map_err(|e| format!("cannot locate the scour-secrets executable: {e}"))?;
        let var = |k: &str| std::env::var(k).ok();
        let secrets_dir_resolved = var("SCOUR_SECRETS_SECRETS_DIR")
            .filter(|s| !s.is_empty())
            .map(|d| super::guards::canonical_path(std::path::Path::new(&d)));
        let files_denylist = var("SCOUR_SECRETS_MCP_FILES_DENYLIST")
            .map(|raw| super::guards::compile_denylist(&raw))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            bin,
            max_content_bytes: positive(
                var("SCOUR_SECRETS_MCP_MAX_CONTENT_BYTES"),
                DEFAULT_MAX_CONTENT_BYTES,
            ),
            max_archive_depth: positive(
                var("SCOUR_SECRETS_MCP_MAX_ARCHIVE_DEPTH"),
                DEFAULT_MAX_ARCHIVE_DEPTH,
            ),
            timeout: Duration::from_millis(positive(
                var("SCOUR_SECRETS_MCP_TIMEOUT_MS"),
                DEFAULT_TIMEOUT_MS,
            )),
            threads: var("SCOUR_SECRETS_MCP_THREADS")
                .and_then(|t| t.trim().parse::<u32>().ok())
                .filter(|n| *n > 0),
            secrets_dir_resolved,
            files_denylist,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::positive;

    #[test]
    fn positive_falls_back_on_bad_input() {
        assert_eq!(positive(Some("10".into()), 5u32), 10);
        assert_eq!(positive(Some("0".into()), 5u32), 5);
        assert_eq!(positive(Some("-3".into()), 5u32), 5);
        assert_eq!(positive(Some("abc".into()), 5u32), 5);
        assert_eq!(positive(None, 5u32), 5);
    }
}
