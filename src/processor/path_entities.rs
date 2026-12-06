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
//! 1. `/:ns/…/:project/-/<route>` — every segment before the first `-`
//!    separator (route keywords included: a project may be named `issues`).
//! 2. `/groups/<g>/<g>/…` — consecutive segments after `groups` until a
//!    route keyword; `/users/<u>` and `/u/<u>` — the following segment.
//! 3. Clone paths — `<ns>/…/<project>.git`, standalone, mid-path
//!    (`/ns/proj.git/info/refs`) or inside a command string — every segment
//!    up to the `.git` one, suffix preserved. The argument of a git transport
//!    verb (`git-upload-pack 'ns/proj'`) is a repo path with or without `.git`.
//! 4. REST API — the ID after `projects`/`groups`/`users`/`namespaces`, with
//!    `%2F`-encoded namespaces split into their parts.
//! 5. Bare / legacy routes (`/ns/proj`, `/ns/proj/merge_requests/7`) —
//!    segments up to the first route keyword. This is the weakest shape (a
//!    scanner probe like `/config` or `/actuator/gateway/routes` looks the
//!    same), so these segments are replaced in the value but never recorded:
//!    they are not seeded run-wide or written back.
//! 6. Query strings: identity keys (`username`, `search`, …) at any length,
//!    other values of ≥ 8 bytes (`?private_token=…`), keys kept; protocol
//!    values (`service=git-upload-pack`) kept.
//!
//! **Fail closed:** a value with a possible identity segment that none of
//! these shapes accounts for is reported as unrecognised, and the caller
//! replaces it whole with the rule's category — it is never passed through.
//!
//! Guards: route keywords, GitLab's reserved top-level names (never a
//! namespace), Linux root directories without a `/-/` route
//! (`/var/opt/gitlab/…` is a filesystem path), pure-numeric IDs, and
//! segments shorter than 2 bytes are never treated as identity.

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

/// Names GitLab reserves at the top level (`Gitlab::PathRegex::
/// TOP_LEVEL_ROUTES`): no user or group can have them, so a path starting
/// with one never has a namespace there. Later segments are still checked
/// (`/admin/users/<name>`), and fail closed when no shape fits. `-`,
/// `groups`, `users` and `api` are left out: they have shapes of their own.
const TOP_LEVEL_ROUTES: &[&str] = &[
    ".well-known",
    "404.html",
    "422.html",
    "500.html",
    "502.html",
    "503.html",
    "admin",
    "apple-touch-icon.png",
    "assets",
    "dashboard",
    "deploy.html",
    "explore",
    "favicon.ico",
    "favicon.png",
    "health_check",
    "help",
    "import",
    "jwt",
    "login",
    "o",
    "oauth",
    "profile",
    "projects",
    "public",
    "robots.txt",
    "s",
    "search",
    "sitemap",
    "sitemap.xml",
    "sitemap.xml.gz",
    "slash-command-logo.png",
    "snippets",
    "unsubscribes",
    "uploads",
    "v2",
];

/// Filesystem roots — a path starting with one of these is a Linux path
/// (`/var/opt/gitlab/git-data`), not a GitLab route; never decomposed.
const LINUX_ROOTS: &[&str] = &[
    "var", "opt", "etc", "usr", "bin", "sbin", "lib", "lib64", "home", "tmp", "proc", "sys", "dev",
    "run", "srv", "mnt", "media", "root", "boot",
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

/// Replace a weak-signal segment (a bare route) without recording it, so it
/// is never seeded run-wide or saved: it may be a scanner probe word.
fn replace_segment_unrecorded(seg: &str, store: &MappingStore) -> Result<String> {
    Ok(store
        .get_or_insert_unrecorded(&Category::Name, seg)?
        .to_string())
}

/// Scrub the identity segments of a GitLab route path / clone path / command
/// string.
///
/// Returns `Ok(Some(transformed))` when every segment of the value is
/// accounted for — identity segments replaced, the rest route vocabulary,
/// numeric IDs, or route arguments after a recognised shape. A value that
/// needs no change (a route-only path like `/-/health`) comes back as
/// `Some(value)`.
///
/// Returns `Ok(None)` when the value has a segment that could be an identity
/// but matches no recognised shape. The caller **must** then fall back to the
/// rule's whole-value category replacement: an unrecognised GitLab path is
/// redacted entirely rather than passed through (fail closed).
///
/// Values containing `://` (full URLs) are NOT handled here — the caller
/// falls back to the rule's normal whole-value category replacement, which
/// scrubs the host as well.
pub(crate) fn scrub_gitlab_path_entities(
    value: &str,
    store: &MappingStore,
) -> Result<Option<String>> {
    // Command strings (`git-upload-pack 'group/project.git'`): transform each
    // whitespace token that looks like a clone path, preserve everything else.
    if value.contains(char::is_whitespace) {
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        let mut after_git_verb = false;
        while !rest.is_empty() {
            let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let (token, tail) = rest.split_at(token_end);
            match scrub_command_token(token, after_git_verb, store)? {
                Some(t) => out.push_str(&t),
                None => return Ok(None),
            }
            after_git_verb = GIT_VERBS.contains(&unquote(token).1);
            let ws_end = tail
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(tail.len());
            let (ws, next) = tail.split_at(ws_end);
            out.push_str(ws);
            rest = next;
        }
        return Ok(Some(out));
    }

    let (path, query) = match value.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (value, None),
    };
    let Some(scrubbed_path) = scrub_path(path, store)? else {
        return Ok(None);
    };
    match query {
        Some(q) => Ok(Some(format!("{scrubbed_path}?{}", scrub_query(q, store)?))),
        None => Ok(Some(scrubbed_path)),
    }
}

/// Git transport verbs whose argument is always a repository path.
const GIT_VERBS: &[&str] = &["git-upload-pack", "git-receive-pack", "git-upload-archive"];

/// Split surrounding single/double quotes off a token.
fn unquote(token: &str) -> (&str, &str) {
    match token.as_bytes() {
        [b'\'', .., b'\''] if token.len() >= 2 => ("'", &token[1..token.len() - 1]),
        [b'"', .., b'"'] if token.len() >= 2 => ("\"", &token[1..token.len() - 1]),
        _ => ("", token),
    }
}

/// One whitespace-delimited command token: strip surrounding quotes, and if
/// the inner text is a repository path — it follows a git transport verb,
/// contains a `/`, or ends in `.git` — scrub its segments. `None` means the
/// path matched no recognised shape (fail closed).
// GitLab clone paths are literally lowercase `.git` — the clippy suggestion
// (case-insensitive extension compare) would loosen the shape for no gain.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn scrub_command_token(
    token: &str,
    after_git_verb: bool,
    store: &MappingStore,
) -> Result<Option<String>> {
    let (quote, inner) = unquote(token);
    let transformed = if after_git_verb || inner.contains('/') || inner.ends_with(".git") {
        match scrub_path(inner, store)? {
            Some(t) => t,
            None => return Ok(None),
        }
    } else {
        inner.to_string()
    };
    Ok(Some(format!("{quote}{transformed}{quote}")))
}

/// A segment that names a group/project inside a namespace position. Unlike
/// [`is_identity`], route vocabulary is *not* excluded: a project may be
/// called `terraform` or `issues`, and in a namespace position it is a name.
fn is_namespace_segment(seg: &str) -> bool {
    seg.len() >= 2 && !seg.bytes().all(|b| b.is_ascii_digit()) && !seg.contains(':')
}

/// Strip a `.wiki.git` / `.git` clone suffix.
fn strip_git_suffix(seg: &str) -> (&str, &'static str) {
    if let Some(b) = seg.strip_suffix(".wiki.git") {
        (b, ".wiki.git")
    } else if let Some(b) = seg.strip_suffix(".git") {
        (b, ".git")
    } else {
        (seg, "")
    }
}

/// Replace an API path ID segment (`acme%2Fsecret-proj`): each `%2F`-encoded
/// namespace part becomes its own Name mapping, so the phase-2 literal pass
/// scrubs the same names wherever they appear unencoded.
fn replace_api_id(seg: &str, store: &MappingStore) -> Result<String> {
    let mut out = String::with_capacity(seg.len());
    let mut rest = seg;
    loop {
        // `%2F` is ASCII, so the byte offsets are char boundaries.
        let sep = rest
            .as_bytes()
            .windows(3)
            .position(|w| w.eq_ignore_ascii_case(b"%2F"));
        let (part, tail) = match sep {
            Some(i) => (&rest[..i], Some((&rest[i..i + 3], &rest[i + 3..]))),
            None => (rest, None),
        };
        if is_namespace_segment(part) {
            out.push_str(&replace_segment(part, store)?);
        } else {
            out.push_str(part);
        }
        match tail {
            Some((enc, next)) => {
                out.push_str(enc);
                rest = next;
            }
            None => break,
        }
    }
    // The phase-2 literal pass matches the parts word-bounded, and the `F`
    // of `%2F` is a word char — so `acme%2Fsecret-proj` would keep its
    // second part. Alias the whole encoded segment to its replacement so the
    // literal pass rewrites it as one unit wherever it appears.
    if out != seg {
        store.register_alias(&Category::Name, seg, &out);
    }
    Ok(out)
}

/// Scrub the identity segments of a single (query-less) path. `None` means
/// the path has a possible identity segment that no shape accounts for.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn scrub_path(path: &str, store: &MappingStore) -> Result<Option<String>> {
    let segments: Vec<&str> = path.split('/').collect();
    let first_real = segments.iter().position(|s| !s.is_empty());
    let Some(first_idx) = first_real else {
        return Ok(Some(path.to_string()));
    };

    let dash = segments.iter().position(|s| *s == "-");
    // First segment carrying a clone suffix — the repository may sit
    // mid-path (`/ns/proj.git/info/refs`).
    let git_idx = segments
        .iter()
        .position(|s| s.ends_with(".git") && s.len() > ".git".len());

    // Filesystem path (`/var/opt/gitlab/git-data/…/proj.git`), not a route —
    // unless it has the `/-/` route separator, so a top-level group named
    // `dev`/`srv`/`home` is still decomposed.
    if dash.is_none() && LINUX_ROOTS.contains(&segments[first_idx]) {
        return Ok(Some(path.to_string()));
    }

    // `identity[i]`: replace segment i. `api_id[i]`: replace it as an API ID.
    let mut identity = vec![false; segments.len()];
    let mut api_id = vec![false; segments.len()];
    // Segments from this index on are route arguments (branch names, file
    // paths) after a recognised shape, and are not identity-checked.
    let mut args_from = segments.len();
    // Shape 5 (a bare route) is a weak signal: replace, but do not record.
    let mut weak = false;

    if let Some(dash_idx) = dash {
        // Shape 1: everything before `/-/` is namespace/project — keywords
        // included (a project may be named `issues`), except a leading
        // `groups` prefix.
        // A reserved top-level route (`/uploads/-/system/…`) holds no
        // namespace at all.
        let start = if segments[first_idx] == "groups" {
            first_idx + 1
        } else if TOP_LEVEL_ROUTES.contains(&segments[first_idx]) {
            dash_idx
        } else {
            first_idx
        };
        for i in start..dash_idx {
            identity[i] = is_namespace_segment(segments[i]);
        }
        args_from = dash_idx;
    } else if let Some(git) = git_idx {
        // Shape 3: clone path — every segment up to and including the `.git`
        // one is namespace/project; what follows (`info/refs`) is the route.
        for i in first_idx..=git {
            identity[i] = is_namespace_segment(strip_git_suffix(segments[i]).0);
        }
        args_from = git + 1;
    } else if segments[first_idx] == "groups" {
        // Shape 2a: consecutive segments after `groups` until a keyword.
        let mut i = first_idx + 1;
        while i < segments.len() && !segments[i].is_empty() && !is_route_keyword(segments[i]) {
            identity[i] = is_identity(segments[i]);
            i += 1;
        }
        args_from = i;
    } else if segments[first_idx] == "users" || segments[first_idx] == "u" {
        // Shape 2b: the single following segment.
        if let Some(seg) = segments.get(first_idx + 1) {
            identity[first_idx + 1] = is_identity(seg);
        }
        args_from = first_idx + 2;
    } else if segments[first_idx] == "api" {
        // Shape 4: REST API — the ID after `projects`/`groups`/`users`/
        // `namespaces` names the resource (`acme%2Fsecret-proj`, `jdoe`).
        // Other segments are route vocabulary or arguments.
        for i in first_idx + 1..segments.len() {
            if matches!(
                segments[i - 1],
                "projects" | "groups" | "users" | "namespaces"
            ) && is_identity(segments[i])
            {
                api_id[i] = true;
            }
        }
        args_from = first_idx;
    } else if !is_route_keyword(segments[first_idx])
        && !TOP_LEVEL_ROUTES.contains(&segments[first_idx])
    {
        // Shape 5: legacy / bare namespace route (`/ns/proj`,
        // `/ns/proj/merge_requests/7`, `ns/proj` clone path) — segments up to
        // the first route keyword are namespace/project. A dotted segment
        // (`favicon.ico`) is left unaccounted, so such paths fail closed
        // rather than seeding a file name as a bundle-wide literal.
        let mut i = first_idx;
        while i < segments.len() && !segments[i].is_empty() && !is_route_keyword(segments[i]) {
            identity[i] = is_namespace_segment(segments[i]) && !segments[i].contains('.');
            i += 1;
        }
        args_from = i;
        weak = true;
    }

    // Fail closed: a possible identity segment no shape accounted for.
    let unaccounted = (first_idx..args_from.min(segments.len()))
        .any(|i| !identity[i] && !api_id[i] && is_identity(segments[i]));
    if unaccounted {
        return Ok(None);
    }

    let mut out: Vec<String> = Vec::with_capacity(segments.len());
    for (i, seg) in segments.iter().enumerate() {
        if identity[i] && weak {
            out.push(replace_segment_unrecorded(seg, store)?);
        } else if identity[i] {
            // Preserve `.git` / `.wiki.git` suffixes.
            let (bare, suffix) = strip_git_suffix(seg);
            out.push(format!("{}{suffix}", replace_segment(bare, store)?));
        } else if api_id[i] {
            out.push(replace_api_id(seg, store)?);
        } else {
            out.push((*seg).to_string());
        }
    }
    Ok(Some(out.join("/")))
}

/// Query keys whose value is an identity at any length (`?username=jdoe`).
const IDENTITY_QUERY_KEYS: &[&str] = &[
    "username",
    "user",
    "login",
    "email",
    "search",
    "namespace",
    "project",
    "group",
    "name",
    "author_username",
    "assignee_username",
];

/// Query keys whose value is protocol vocabulary, never a secret
/// (`?service=git-upload-pack`).
const ENUM_QUERY_KEYS: &[&str] = &["service", "state", "scope", "sort", "order_by", "format"];

/// Scrub query-string parameter values — identity keys at any length,
/// anything else of ≥ 8 bytes (`?private_token=…`, `?key=…`) — keeping the
/// keys readable.
fn scrub_query(query: &str, store: &MappingStore) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some((k, v)) if !v.is_empty() && IDENTITY_QUERY_KEYS.contains(&k) => {
                let token = store.get_or_insert(&Category::Name, v)?;
                parts.push(format!("{k}={token}"));
            }
            Some((k, v)) if v.len() >= 8 && !ENUM_QUERY_KEYS.contains(&k) => {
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
        let out = scrub_gitlab_path_entities("/top-grp/sub-grp/secret-proj/-/merge_requests/7", &s)
            .unwrap()
            .unwrap();
        assert!(!out.contains("top-grp"), "{out}");
        assert!(!out.contains("secret-proj"), "{out}");
        assert!(out.contains("/-/merge_requests/7"), "{out}");
    }

    #[test]
    fn groups_and_users_shapes() {
        let s = store();
        let out = scrub_gitlab_path_entities("/groups/acme/platform/-/issues", &s)
            .unwrap()
            .unwrap();
        assert!(!out.contains("acme"), "{out}");
        assert!(out.ends_with("/-/issues"), "{out}");

        let out = scrub_gitlab_path_entities("/users/jdoe42/projects", &s)
            .unwrap()
            .unwrap();
        assert!(!out.contains("jdoe42"), "{out}");
        assert!(out.starts_with("/users/"), "{out}");
        assert!(out.ends_with("/projects"), "{out}");
    }

    #[test]
    fn clone_command_keeps_verb_and_git_suffix() {
        let s = store();
        let out = scrub_gitlab_path_entities("git-upload-pack 'grp/secproj.git'", &s)
            .unwrap()
            .unwrap();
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
            scrub_gitlab_path_entities(fs_path, &s).unwrap().unwrap(),
            fs_path
        );
        let api = "/api/v4/internal/allowed";
        assert_eq!(scrub_gitlab_path_entities(api, &s).unwrap().unwrap(), api);
    }

    #[test]
    fn query_values_scrubbed_keys_kept() {
        let s = store();
        let out = scrub_gitlab_path_entities(
            "/api/v4/internal/allowed?key=shellsecret123456&action=git",
            &s,
        )
        .unwrap()
        .unwrap();
        assert!(!out.contains("shellsecret123456"), "{out}");
        assert!(out.contains("key="), "{out}");
        assert!(out.contains("action=git"), "{out}");
    }

    #[test]
    fn numeric_ids_and_health_checks_survive() {
        let s = store();
        let health = "/-/health";
        assert_eq!(
            scrub_gitlab_path_entities(health, &s).unwrap().unwrap(),
            health
        );
        let out = scrub_gitlab_path_entities("/1234/5678/-/issues", &s)
            .unwrap()
            .unwrap();
        assert_eq!(out, "/1234/5678/-/issues");
    }

    fn scrub(v: &str, s: &MappingStore) -> Option<String> {
        scrub_gitlab_path_entities(v, s).unwrap()
    }

    #[test]
    fn clone_command_without_git_suffix_scrubbed() {
        let s = store();
        for v in [
            "git-upload-pack 'acme/secret-proj'",
            "git-receive-pack '/acme/secret-proj'",
            "git-upload-archive 'secret-proj'",
        ] {
            let out = scrub(v, &s).expect(v);
            assert!(!out.contains("secret-proj"), "{v} -> {out}");
            assert!(!out.contains("acme"), "{v} -> {out}");
            assert!(out.starts_with("git-"), "{out}");
        }
    }

    #[test]
    fn smart_http_clone_scrubs_repo_mid_path() {
        let s = store();
        let out = scrub(
            "/acme/secret-proj.git/info/refs?service=git-upload-pack",
            &s,
        )
        .unwrap();
        assert!(!out.contains("acme"), "{out}");
        assert!(!out.contains("secret-proj"), "{out}");
        assert!(
            out.contains(".git/info/refs?service=git-upload-pack"),
            "{out}"
        );
    }

    #[test]
    fn api_encoded_namespace_scrubbed() {
        let s = store();
        let out = scrub("/api/v4/projects/acme%2Fsecret-proj/merge_requests", &s).unwrap();
        assert!(!out.contains("acme"), "{out}");
        assert!(!out.contains("secret-proj"), "{out}");
        assert!(out.starts_with("/api/v4/projects/"), "{out}");
        assert!(out.contains("%2F"), "{out}");
        assert!(out.ends_with("/merge_requests"), "{out}");
        // Numeric IDs stay readable.
        let id = "/api/v4/projects/123/merge_requests";
        assert_eq!(scrub(id, &s).unwrap(), id);
    }

    #[test]
    fn bare_and_legacy_namespace_routes_scrubbed() {
        let s = store();
        for v in [
            "/acme/secret-proj",
            "/acme/secret-proj/merge_requests/7",
            "/acme",
        ] {
            let out = scrub(v, &s).expect(v);
            assert!(!out.contains("acme"), "{v} -> {out}");
            assert!(!out.contains("secret-proj"), "{v} -> {out}");
        }
    }

    #[test]
    fn linux_root_named_group_with_dash_route_scrubbed() {
        let s = store();
        let out = scrub("/dev/payments-api/-/merge_requests/3", &s).unwrap();
        assert!(!out.contains("payments-api"), "{out}");
        assert!(out.ends_with("/-/merge_requests/3"), "{out}");
    }

    #[test]
    fn keyword_named_project_in_namespace_position_scrubbed() {
        let s = store();
        let out = scrub("/acme/terraform/-/pipelines", &s).unwrap();
        assert!(!out.contains("acme"), "{out}");
        assert!(!out.contains("terraform"), "{out}");
        assert!(out.ends_with("/-/pipelines"), "{out}");
    }

    #[test]
    fn identity_query_keys_scrubbed_at_any_length() {
        let s = store();
        let out = scrub("/api/v4/users?username=jdoe&state=active", &s).unwrap();
        assert!(!out.contains("jdoe"), "{out}");
        assert!(out.contains("state=active"), "{out}");
    }

    /// GitLab reserves these top-level names (Gitlab::PathRegex
    /// TOP_LEVEL_ROUTES), so no group or user can have them: what follows is
    /// route, not identity. `/uploads/-/system/…` used to be read as a
    /// namespace `uploads` and seeded run-wide.
    #[test]
    fn reserved_top_level_routes_are_never_namespaces() {
        let s = store();
        for v in [
            "/uploads/-/system/user/avatar/1/avatar.png",
            "/assets",
            "/-/health",
        ] {
            assert_eq!(scrub(v, &s).as_deref(), Some(v), "{v}");
        }
        // Not a namespace, but a later segment no shape accounts for still
        // fails closed rather than passing through.
        assert_eq!(scrub("/uploads/user/x", &s), None);
        assert_eq!(s.len(), 0, "nothing recorded");
    }

    /// A bare route (`/config`, `/actuator/gateway/routes`) is the weakest
    /// shape: it may be a group page or a scanner probe. Its segments are
    /// replaced in the value but never recorded, so they are not seeded as
    /// run-wide literals or saved to the discovered overlay, where a common
    /// word would rewrite JSON keys and file names everywhere.
    #[test]
    fn bare_route_segments_are_replaced_but_not_recorded() {
        let s = store();
        for v in [
            "/config",
            "/version",
            "/actuator/gateway/routes",
            "/acme/secret-proj",
        ] {
            let out = scrub(v, &s).expect(v);
            assert_ne!(out, v);
            for seg in v.split('/').filter(|x| !x.is_empty()) {
                assert!(!out.split('/').any(|o| o == seg), "{v} -> {out}");
            }
        }
        assert_eq!(s.len(), 0, "bare-route segments must not be recorded");
        // The same value keeps one replacement within the run.
        assert_eq!(scrub("/config", &s), scrub("/config", &s));
    }

    /// A strong shape still records, and a bare route seen first shares its
    /// replacement with the later strong one.
    #[test]
    fn strong_shapes_record_and_share_bare_replacements() {
        let s = store();
        let bare = scrub("/acme", &s).unwrap();
        let strong = scrub("/acme/proj/-/issues", &s).unwrap();
        assert!(strong.starts_with(&bare), "{bare} vs {strong}");
        assert!(s.forward_lookup(&Category::Name, "acme").is_some());
        assert!(s.forward_lookup(&Category::Name, "proj").is_some());
    }

    #[test]
    fn unrecognised_shapes_fail_closed() {
        let s = store();
        for v in [
            "/explore/projects/starred",
            "/favicon.ico",
            "/acme/my.project",
        ] {
            assert_eq!(scrub(v, &s), None, "{v} should fall back to whole-value");
        }
        // A command whose repo argument has no recognisable shape.
        assert_eq!(scrub("git-upload-pack 'explore/x.y'", &s), None);
    }
}
