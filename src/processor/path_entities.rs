//! GitLab URL-path entity extraction.
//!
//! GitLab route paths embed identity in their segments:
//! `/top-group/sub-group/project/-/merge_requests/7`,
//! `/groups/acme/platform/-/issues`, `/users/jdoe`, and clone paths like
//! `group/project.git` inside gitlab-shell commands. Whole-value replacement
//! of such fields destroys the route (the triage signal); leaving them leaks
//! the group/project/user names. This module replaces only the identity
//! segments — route keywords, separators, and the query-string keys survive —
//! and records each replaced segment in the store so the phase-2 literal pass
//! scrubs the same names wherever else they appear.
//!
//! Activated per field rule via `path_entities: true`. Shapes handled:
//!
//! 1. `/:ns/…/:project/-/<route>` — segments before the first `-` separator.
//! 2. `/groups/<g>/<g>/…` — consecutive segments after `groups` until a
//!    route keyword; `/users/<u>` and `/u/<u>` — the following segment.
//! 3. `<ns>/…/<project>.git` tokens (standalone or inside a command string) —
//!    every segment, with the `.git`/`.wiki.git` suffix preserved.
//! 4. Query strings: every `key=value` value of ≥ 8 bytes is replaced
//!    (`?private_token=…`, `?key=…`), keys survive.
//!
//! Guards: route keywords, Linux root directories (`/var/opt/gitlab/…` is a
//! filesystem path, not a route), pure-numeric IDs, and segments shorter
//! than 2 bytes are never treated as identity.

use crate::category::Category;
use crate::error::Result;
use crate::store::MappingStore;

/// GitLab routing vocabulary — path segments that identify the endpoint,
/// not the user/group/project. Sourced from GitLab's route map and
/// gitlab-scrubber's keyword lists.
const ROUTE_KEYWORDS: &[&str] = &[
    "-",
    "api",
    "v4",
    "graphql",
    "groups",
    "users",
    "u",
    "organizations",
    "projects",
    "dashboard",
    "admin",
    "help",
    "search",
    "explore",
    "public",
    "assets",
    "uploads",
    "files",
    "raw",
    "blob",
    "tree",
    "commits",
    "commit",
    "merge_requests",
    "issues",
    "wiki",
    "wikis",
    "pipelines",
    "jobs",
    "artifacts",
    "environments",
    "deployments",
    "releases",
    "packages",
    "package_files",
    "container_registry",
    "registry",
    "settings",
    "members",
    "activity",
    "snippets",
    "boards",
    "milestones",
    "labels",
    "edit",
    "new",
    "ide",
    "web_ide",
    "sign_in",
    "sign_out",
    "sign_up",
    "oauth",
    "callback",
    "saml",
    "sso",
    "sessions",
    "password",
    "profile",
    "preferences",
    "notes",
    "discussions",
    "refs",
    "branches",
    "tags",
    "compare",
    "forks",
    "badges",
    "hooks",
    "services",
    "integrations",
    "repository",
    "info",
    "git-upload-pack",
    "git-receive-pack",
    "objects",
    "lfs",
    "locks",
    "autocomplete",
    "health",
    "liveness",
    "readiness",
    "metrics",
    "unsubscribe",
    "invites",
    "import",
    "export",
    "archive",
    "find_file",
    "blame",
    "network",
    "graphs",
    "contributors",
    "runners",
    "terraform",
    "security",
    "todos",
    "internal",
    "allowed",
];

/// Filesystem roots — a path starting with one of these is a Linux path
/// (`/var/opt/gitlab/git-data`), not a GitLab route; never decomposed.
const LINUX_ROOTS: &[&str] = &[
    "var", "opt", "etc", "usr", "bin", "sbin", "lib", "lib64", "home", "tmp", "proc", "sys",
    "dev", "run", "srv", "mnt", "media", "root", "boot",
];

fn is_route_keyword(seg: &str) -> bool {
    ROUTE_KEYWORDS.contains(&seg)
}

/// A segment eligible for identity replacement: long enough to be a name,
/// not routing vocabulary, not a bare numeric ID, no scheme/digest colon.
fn is_identity(seg: &str) -> bool {
    seg.len() >= 2
        && !is_route_keyword(seg)
        && !seg.bytes().all(|b| b.is_ascii_digit())
        && !seg.contains(':')
        && !seg.starts_with('.')
}

/// Replace an identity segment through the store (Name category, so the
/// phase-2 literal propagates word-bounded).
fn replace_segment(seg: &str, store: &MappingStore) -> Result<String> {
    Ok(store.get_or_insert(&Category::Name, seg)?.to_string())
}

/// Scrub the identity segments of a GitLab route path / clone path / command
/// string. Returns the transformed value; unmatched shapes come back with at
/// most the query string scrubbed.
///
/// Values containing `://` (full URLs) are NOT handled here — the caller
/// falls back to the rule's normal whole-value category replacement, which
/// scrubs the host as well.
pub(crate) fn scrub_gitlab_path_entities(value: &str, store: &MappingStore) -> Result<String> {
    // Command strings (`git-upload-pack 'group/project.git'`): transform each
    // whitespace token that looks like a clone path, preserve everything else.
    if value.contains(char::is_whitespace) {
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        while !rest.is_empty() {
            let token_end = rest
                .find(char::is_whitespace)
                .unwrap_or(rest.len());
            let (token, tail) = rest.split_at(token_end);
            out.push_str(&scrub_command_token(token, store)?);
            let ws_end = tail
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(tail.len());
            let (ws, next) = tail.split_at(ws_end);
            out.push_str(ws);
            rest = next;
        }
        return Ok(out);
    }

    let (path, query) = match value.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (value, None),
    };
    let scrubbed_path = scrub_path(path, store)?;
    match query {
        Some(q) => Ok(format!("{scrubbed_path}?{}", scrub_query(q, store)?)),
        None => Ok(scrubbed_path),
    }
}

/// One whitespace-delimited command token: strip surrounding quotes, and if
/// the inner text is a clone path (`ns/project.git`), scrub its segments.
// GitLab clone paths are literally lowercase `.git` — the clippy suggestion
// (case-insensitive extension compare) would loosen the shape for no gain.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn scrub_command_token(token: &str, store: &MappingStore) -> Result<String> {
    let (quote, inner) = match token.as_bytes() {
        [b'\'', .., b'\''] if token.len() >= 2 => ("'", &token[1..token.len() - 1]),
        [b'"', .., b'"'] if token.len() >= 2 => ("\"", &token[1..token.len() - 1]),
        _ => ("", token),
    };
    let transformed = if inner.contains('/') || inner.ends_with(".git") {
        scrub_path(inner, store)?
    } else {
        inner.to_string()
    };
    Ok(format!("{quote}{transformed}{quote}"))
}

/// Scrub the identity segments of a single (query-less) path.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn scrub_path(path: &str, store: &MappingStore) -> Result<String> {
    let segments: Vec<&str> = path.split('/').collect();
    let first_real = segments.iter().position(|s| !s.is_empty());
    let Some(first_idx) = first_real else {
        return Ok(path.to_string());
    };

    // Filesystem path, not a route.
    if LINUX_ROOTS.contains(&segments[first_idx]) {
        return Ok(path.to_string());
    }

    let dash = segments.iter().position(|s| *s == "-");
    let last_is_git = segments
        .last()
        .is_some_and(|s| s.ends_with(".git"));

    // Which segment indices carry identity?
    let mut identity: Vec<usize> = Vec::new();
    if let Some(dash_idx) = dash {
        // Shape 1: everything before `/-/` that isn't routing vocabulary.
        identity.extend((first_idx..dash_idx).filter(|&i| is_identity(segments[i])));
    } else if segments[first_idx] == "groups" {
        // Shape 2a: consecutive segments after `groups` until a keyword.
        for (i, seg) in segments.iter().enumerate().skip(first_idx + 1) {
            if seg.is_empty() || is_route_keyword(seg) {
                break;
            }
            if is_identity(seg) {
                identity.push(i);
            }
        }
    } else if segments[first_idx] == "users" || segments[first_idx] == "u" {
        // Shape 2b: the single following segment.
        if let Some(seg) = segments.get(first_idx + 1) {
            if is_identity(seg) {
                identity.push(first_idx + 1);
            }
        }
    } else if last_is_git {
        // Shape 3: clone path — every non-keyword segment is identity.
        identity.extend((first_idx..segments.len()).filter(|&i| {
            let seg = segments[i].strip_suffix(".git").unwrap_or(segments[i]);
            let seg = seg.strip_suffix(".wiki").unwrap_or(seg);
            is_identity(seg)
        }));
    }

    if identity.is_empty() {
        return Ok(path.to_string());
    }

    let mut out: Vec<String> = Vec::with_capacity(segments.len());
    for (i, seg) in segments.iter().enumerate() {
        if identity.contains(&i) {
            // Preserve `.git` / `.wiki.git` suffixes on the last segment.
            let (bare, suffix) = if let Some(b) = seg.strip_suffix(".wiki.git") {
                (b, ".wiki.git")
            } else if let Some(b) = seg.strip_suffix(".git") {
                (b, ".git")
            } else {
                (*seg, "")
            };
            out.push(format!("{}{suffix}", replace_segment(bare, store)?));
        } else {
            out.push((*seg).to_string());
        }
    }
    Ok(out.join("/"))
}

/// Scrub query-string parameter values (≥ 8 bytes) — `?private_token=…`,
/// `?key=…` — keeping the keys readable.
fn scrub_query(query: &str, store: &MappingStore) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some((k, v)) if v.len() >= 8 => {
                let token = store.get_or_insert(&Category::AuthToken, v)?;
                parts.push(format!("{k}={token}"));
            }
            _ => parts.push(pair.to_string()),
        }
    }
    Ok(parts.join("&"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::HmacGenerator;
    use std::sync::Arc;

    fn store() -> MappingStore {
        MappingStore::new(Arc::new(HmacGenerator::new([42u8; 32])), None)
    }

    #[test]
    fn dash_route_scrubs_namespace_keeps_route() {
        let s = store();
        let out =
            scrub_gitlab_path_entities("/top-grp/sub-grp/secret-proj/-/merge_requests/7", &s)
                .unwrap();
        assert!(!out.contains("top-grp"), "{out}");
        assert!(!out.contains("secret-proj"), "{out}");
        assert!(out.contains("/-/merge_requests/7"), "{out}");
    }

    #[test]
    fn groups_and_users_shapes() {
        let s = store();
        let out = scrub_gitlab_path_entities("/groups/acme/platform/-/issues", &s).unwrap();
        assert!(!out.contains("acme"), "{out}");
        assert!(out.ends_with("/-/issues"), "{out}");

        let out = scrub_gitlab_path_entities("/users/jdoe42/projects", &s).unwrap();
        assert!(!out.contains("jdoe42"), "{out}");
        assert!(out.starts_with("/users/"), "{out}");
        assert!(out.ends_with("/projects"), "{out}");
    }

    #[test]
    fn clone_command_keeps_verb_and_git_suffix() {
        let s = store();
        let out =
            scrub_gitlab_path_entities("git-upload-pack 'grp/secproj.git'", &s).unwrap();
        assert!(out.starts_with("git-upload-pack '"), "{out}");
        assert!(out.ends_with(".git'"), "{out}");
        assert!(!out.contains("grp/"), "{out}");
        assert!(!out.contains("secproj"), "{out}");
    }

    #[test]
    fn filesystem_paths_and_plain_routes_untouched() {
        let s = store();
        let fs_path = "/var/opt/gitlab/git-data/repositories";
        assert_eq!(
            scrub_gitlab_path_entities(fs_path, &s).unwrap(),
            fs_path
        );
        let api = "/api/v4/internal/allowed";
        assert_eq!(scrub_gitlab_path_entities(api, &s).unwrap(), api);
    }

    #[test]
    fn query_values_scrubbed_keys_kept() {
        let s = store();
        let out = scrub_gitlab_path_entities(
            "/api/v4/internal/allowed?key=shellsecret123456&action=git",
            &s,
        )
        .unwrap();
        assert!(!out.contains("shellsecret123456"), "{out}");
        assert!(out.contains("key="), "{out}");
        assert!(out.contains("action=git"), "{out}");
    }

    #[test]
    fn numeric_ids_and_health_checks_survive() {
        let s = store();
        let health = "/-/health";
        assert_eq!(scrub_gitlab_path_entities(health, &s).unwrap(), health);
        let out = scrub_gitlab_path_entities("/1234/5678/-/issues", &s).unwrap();
        assert_eq!(out, "/1234/5678/-/issues");
    }
}
