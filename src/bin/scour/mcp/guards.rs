//! Argument guards: path rules, the operator `files` denylist, size limits,
//! and flag-injection checks.
//!
//! These are defence in depth for a server that an LLM drives. They are
//! best-effort by nature (a path can be swapped between this check and the
//! subprocess opening it), so OS-level permissions remain the authoritative
//! boundary; see docs/mcp.md.

use super::config::Config;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Built-in `llm_template` names (anything else is a template file path).
pub(crate) const BUILTIN_TEMPLATES: [&str; 3] =
    ["troubleshoot", "review-config", "review-security"];

/// Compile `SCOUR_SECRETS_MCP_FILES_DENYLIST` (comma-separated globs).
///
/// `*` stays within one path segment and `**` spans segments, so
/// `secrets/**` blocks everything under any `secrets/` directory and
/// `*.key` blocks every `.key` file (bare patterns also match the basename).
///
/// # Errors
///
/// Names the first pattern that does not compile.
pub(crate) fn compile_denylist(raw: &str) -> Result<Vec<glob::Pattern>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            glob::Pattern::new(p).map_err(|e| {
                format!("SCOUR_SECRETS_MCP_FILES_DENYLIST pattern '{p}' is invalid: {e}")
            })
        })
        .collect()
}

/// Resolve `p` to an absolute path with symlinks followed, so a symlink in an
/// allowed directory cannot reach a protected target. For paths that do not
/// exist yet (output targets), the longest existing ancestor is resolved and
/// the missing tail re-appended.
pub(crate) fn canonical_path(p: &Path) -> PathBuf {
    let absolute = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut head = absolute.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&head) {
            let mut out = real;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (head.parent(), head.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                head = parent.to_path_buf();
            }
            _ => return absolute,
        }
    }
}

/// Reject `..` segments always, and absolute paths unless `allow_absolute`.
///
/// Ancillary inputs (`secrets_file`, `profile`, a template path, the `init`
/// and `build_secrets` output) must stay relative so they cannot reference
/// system files outside the project; `files` and output targets may be
/// absolute because callers legitimately point at system configs.
pub(crate) fn validate_path(p: &str, param: &str, allow_absolute: bool) -> Result<(), String> {
    if !allow_absolute && (p.starts_with('/') || p.starts_with('\\') || Path::new(p).is_absolute())
    {
        return Err(format!(
            "{param} must be a relative path, not an absolute path"
        ));
    }
    if p.replace('\\', "/").split('/').any(|s| s == "..") {
        return Err(format!(
            "{param} must not contain '..' path traversal segments"
        ));
    }
    Ok(())
}

/// Reject values that the CLI would parse as a flag.
pub(crate) fn no_flag(value: &str, what: &str) -> Result<(), String> {
    if value.starts_with('-') {
        Err(format!(
            "{what} '{value}' must not start with '-' (flag injection)"
        ))
    } else {
        Ok(())
    }
}

/// Every string a denylist pattern is tried against: the path as given and
/// canonicalised, each one's basename, and every trailing run of segments —
/// so `secrets/**` matches `/proj/secrets/db.yaml` whatever the prefix.
fn denylist_candidates(original: &Path, canonical: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for raw in [original, canonical] {
        let norm = raw.to_string_lossy().replace('\\', "/");
        let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if let Some(last) = segments.last() {
            out.insert((*last).to_string());
        }
        for i in 0..segments.len() {
            out.insert(segments[i..].join("/"));
        }
        out.insert(norm);
    }
    out
}

fn matches_denylist(cfg: &Config, original: &Path, canonical: &Path) -> bool {
    let opts = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    let candidates = denylist_candidates(original, canonical);
    cfg.files_denylist
        .iter()
        .any(|pat| candidates.iter().any(|c| pat.matches_with(c, opts)))
}

/// Guard a path the server will read or write against the operator's
/// protected locations: `.password` files, anything inside
/// `SCOUR_SECRETS_SECRETS_DIR`, and `SCOUR_SECRETS_MCP_FILES_DENYLIST`. All
/// checks also run on the symlink-resolved path.
pub(crate) fn validate_files_path(cfg: &Config, p: &str) -> Result<(), String> {
    let original = Path::new(p);
    let canonical = canonical_path(original);
    let is_password = |q: &Path| q.file_name().is_some_and(|n| n == ".password");
    if is_password(original) || is_password(&canonical) {
        return Err(format!(
            "files path '{p}' is not permitted: .password files cannot be processed"
        ));
    }
    if let Some(dir) = &cfg.secrets_dir_resolved {
        if canonical.starts_with(dir) {
            return Err(format!(
                "files path '{p}' is not permitted: path resolves inside SCOUR_SECRETS_SECRETS_DIR"
            ));
        }
    }
    if !cfg.files_denylist.is_empty() && matches_denylist(cfg, original, &canonical) {
        return Err(format!(
            "files path '{p}' is not permitted: matches operator denylist"
        ));
    }
    Ok(())
}

/// Enforce the per-call inline content limit.
pub(crate) fn check_content_size(cfg: &Config, content: &str) -> Result<(), String> {
    let bytes = content.len();
    if bytes > cfg.max_content_bytes {
        return Err(format!(
            "content exceeds maximum allowed size ({bytes} > {} bytes). \
             Increase SCOUR_SECRETS_MCP_MAX_CONTENT_BYTES to allow larger inputs.",
            cfg.max_content_bytes
        ));
    }
    Ok(())
}

/// Namespace and app names: an ASCII alphanumeric, then alphanumerics,
/// `-` and `_`. Blocks flag injection, traversal and comma smuggling.
pub(crate) fn is_safe_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Validate an `app` bundle name.
pub(crate) fn validate_app_name(a: &str) -> Result<(), String> {
    if is_safe_name(a) {
        Ok(())
    } else {
        Err(format!(
            "app '{a}' is invalid: only letters, digits, hyphens, and underscores are allowed"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cfg(deny: &str, secrets_dir: Option<PathBuf>) -> Config {
        Config {
            bin: PathBuf::from("scour-secrets"),
            max_content_bytes: 16,
            max_archive_depth: 5,
            timeout: Duration::from_secs(1),
            threads: None,
            secrets_dir_resolved: secrets_dir.as_deref().map(canonical_path),
            files_denylist: compile_denylist(deny).unwrap(),
        }
    }

    #[test]
    fn relative_only_paths() {
        assert!(validate_path("a/b.yaml", "x", false).is_ok());
        assert!(validate_path("/etc/passwd", "x", false).is_err());
        assert!(validate_path("/etc/passwd", "x", true).is_ok());
        assert!(validate_path("a/../b", "x", true).is_err());
        assert!(validate_path("a\\..\\b", "x", true).is_err());
    }

    #[test]
    fn denylist_matches_basename_and_segments() {
        let c = cfg("secrets/**, *.key", None);
        assert!(validate_files_path(&c, "/proj/secrets/db.yaml").is_err());
        assert!(validate_files_path(&c, "deep/dir/server.key").is_err());
        assert!(validate_files_path(&c, "/proj/app/config.yaml").is_ok());
        // `*` stays within a segment.
        let c = cfg("conf/*.yaml", None);
        assert!(validate_files_path(&c, "conf/a.yaml").is_err());
        assert!(validate_files_path(&c, "conf/sub/a.yaml").is_ok());
    }

    #[test]
    fn password_and_secrets_dir_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let c = cfg("", Some(dir.path().to_path_buf()));
        assert!(validate_files_path(&c, "x/.password").is_err());
        let inside = dir.path().join("ns/secrets.yaml");
        assert!(validate_files_path(&c, inside.to_str().unwrap()).is_err());
        assert!(validate_files_path(&c, "elsewhere.log").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_into_secrets_dir_blocked() {
        let secrets = tempfile::tempdir().unwrap();
        std::fs::write(secrets.path().join("s.yaml"), "x").unwrap();
        let other = tempfile::tempdir().unwrap();
        let link = other.path().join("innocent.yaml");
        std::os::unix::fs::symlink(secrets.path().join("s.yaml"), &link).unwrap();
        let c = cfg("", Some(secrets.path().to_path_buf()));
        assert!(validate_files_path(&c, link.to_str().unwrap()).is_err());
    }

    #[test]
    fn safe_names() {
        assert!(is_safe_name("gitlab"));
        assert!(is_safe_name("a_b-1"));
        assert!(!is_safe_name("-x"));
        assert!(!is_safe_name("a,b"));
        assert!(!is_safe_name("../x"));
        assert!(!is_safe_name(""));
    }

    #[test]
    fn content_limit() {
        let c = cfg("", None);
        assert!(check_content_size(&c, "short").is_ok());
        assert!(check_content_size(&c, "this is far too long").is_err());
    }
}
