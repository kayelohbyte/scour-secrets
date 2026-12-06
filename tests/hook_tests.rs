//! The installed git hooks, run by real git against the built binary.
//!
//! The scan hooks used to pipe staged files through `xargs`, which turns the
//! "secrets found" exit code 2 into 1 (BSD) or 123 (GNU); the hook only
//! blocked on 2, so every commit went through. The sanitize hook wrote
//! `*-sanitized` copies next to the repo root and committed the originals.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const TOKEN: &str = "glpat-AbCdEfGhIjKlMnOpQrSt";

struct Repo {
    _home: TempDir,
    home: PathBuf,
    dir: PathBuf,
}

fn bin_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .parent()
        .unwrap()
        .to_path_buf()
}

impl Repo {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let home_path = home.path().canonicalize().unwrap();
        let dir = home_path.join("repo");
        fs::create_dir(&dir).unwrap();
        let r = Repo {
            _home: home,
            home: home_path,
            dir,
        };
        r.git(&["init", "-q", "-b", "main"]);
        // Never touch an outer repository: a test run from inside a git hook
        // inherits GIT_DIR, and every command below would act on it.
        let git_dir = r.git(&["rev-parse", "--absolute-git-dir"]);
        let git_dir = String::from_utf8_lossy(&git_dir.stdout);
        assert!(
            Path::new(git_dir.trim()).starts_with(&r.home),
            "test repo resolved outside its temp dir: {git_dir}"
        );
        r.git(&["config", "user.email", "t@example.invalid"]);
        r.git(&["config", "user.name", "t"]);
        r.git(&["config", "commit.gpgsign", "false"]);
        r
    }

    fn cmd(&self, program: &str) -> Command {
        let path = format!(
            "{}:{}",
            bin_dir().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut c = Command::new(program);
        // A hook (or any git-driven caller) exports GIT_DIR, GIT_INDEX_FILE
        // and friends; inherited, they redirect these git calls to the
        // caller's repository.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("GIT_") {
                c.env_remove(key);
            }
        }
        c.current_dir(&self.dir)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("cfg"))
            .env("PATH", path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env_remove("SCOUR_SECRETS_SKIP")
            .env_remove("SCOUR_SECRETS_PASSWORD");
        c
    }

    fn git(&self, args: &[&str]) -> Output {
        let out = self.cmd("git").args(args).output().unwrap();
        out
    }

    fn install(&self, args: &[&str]) {
        let out = self
            .cmd(env!("CARGO_BIN_EXE_scour-secrets"))
            .arg("install-hook")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "install-hook: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn commit_count(&self) -> usize {
        let out = self.git(&["rev-list", "--count", "--all"]);
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .unwrap_or(0)
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn pre_commit_scan_blocks_a_staged_secret() {
    let r = Repo::new();
    r.install(&[]);
    r.write("clean.txt", "nothing here\n");
    r.write("sub dir/leak.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "."]);
    let out = r.git(&["commit", "-q", "-m", "leak"]);
    assert!(
        !out.status.success(),
        "commit must be blocked: {}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("commit blocked"), "{}", stderr(&out));
    assert_eq!(r.commit_count(), 0);
}

#[test]
fn pre_commit_scan_allows_a_clean_commit() {
    let r = Repo::new();
    r.install(&[]);
    r.write("clean.txt", "nothing here\n");
    r.git(&["add", "."]);
    let out = r.git(&["commit", "-q", "-m", "clean"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(r.commit_count(), 1);
}

#[test]
fn pre_commit_scan_skip_env_still_works() {
    let r = Repo::new();
    r.install(&[]);
    r.write("leak.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "."]);
    let out = r
        .cmd("git")
        .args(["commit", "-q", "-m", "skip"])
        .env("SCOUR_SECRETS_SKIP", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn pre_push_scan_blocks_a_pushed_secret() {
    let r = Repo::new();
    let remote = r.home.join("remote.git");
    let out = r
        .cmd("git")
        .args(["init", "-q", "--bare"])
        .arg(&remote)
        .output()
        .unwrap();
    assert!(out.status.success());
    r.git(&["remote", "add", "origin", remote.to_str().unwrap()]);
    r.install(&["--hook", "pre-push"]);
    r.write("a.txt", "fine\n");
    r.write("nested/b.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "."]);
    assert!(r.git(&["commit", "-q", "-m", "c"]).status.success());
    let out = r.git(&["push", "-q", "origin", "main"]);
    assert!(
        !out.status.success(),
        "push must be blocked: {}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("push blocked"), "{}", stderr(&out));
}

#[test]
fn pre_commit_sanitize_commits_redacted_files_in_place() {
    let r = Repo::new();
    r.install(&["--mode", "sanitize"]);
    r.write("sub/a.txt", &format!("token {TOKEN}\n"));
    r.write("b.sh", "#!/bin/sh\necho hi\n");
    fs::set_permissions(r.dir.join("b.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    r.git(&["add", "."]);
    let out = r.git(&["commit", "-q", "-m", "s"]);
    assert!(out.status.success(), "{}", stderr(&out));

    let committed = r.git(&["show", "HEAD:sub/a.txt"]);
    let committed = String::from_utf8_lossy(&committed.stdout);
    assert!(committed.starts_with("token "), "{committed}");
    assert!(
        !committed.contains(TOKEN),
        "original committed: {committed}"
    );

    let status = r.git(&["status", "--porcelain", "--untracked-files=all"]);
    assert!(
        status.stdout.is_empty(),
        "no stray files, nothing left unstaged: {}",
        String::from_utf8_lossy(&status.stdout)
    );
    let mode = fs::metadata(r.dir.join("b.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755, "file mode kept");
}

fn commit_ok(r: &Repo, msg: &str) {
    let out = r.git(&["commit", "-q", "-m", msg]);
    assert!(out.status.success(), "{}", stderr(&out));
}

fn commit_blocked(r: &Repo, msg: &str) {
    let before = r.commit_count();
    let out = r.git(&["commit", "-q", "-m", msg]);
    assert!(!out.status.success(), "commit must be blocked");
    assert!(stderr(&out).contains("commit blocked"), "{}", stderr(&out));
    assert_eq!(r.commit_count(), before);
}

/// A staged file named like a flag must not turn the scan into `--help`.
#[test]
fn pre_commit_scan_is_not_fooled_by_a_file_named_like_a_flag() {
    let r = Repo::new();
    r.install(&[]);
    r.write("--help", "harmless\n");
    r.write("leak.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "--", "--help", "leak.txt"]);
    commit_blocked(&r, "flag-named");
}

/// A file named `-` is a file, not standard input.
#[test]
fn pre_commit_scan_checks_a_file_named_dash() {
    let r = Repo::new();
    r.install(&[]);
    r.write("-", &format!("token {TOKEN}\n"));
    r.git(&["add", "--", "-"]);
    commit_blocked(&r, "dash");
}

#[test]
fn pre_push_scan_checks_a_file_named_dash() {
    let r = Repo::new();
    let remote = r.home.join("remote.git");
    assert!(r
        .cmd("git")
        .args(["init", "-q", "--bare"])
        .arg(&remote)
        .output()
        .unwrap()
        .status
        .success());
    r.git(&["remote", "add", "origin", remote.to_str().unwrap()]);
    r.install(&["--hook", "pre-push"]);
    r.write("-", &format!("token {TOKEN}\n"));
    r.git(&["add", "--", "-"]);
    commit_ok(&r, "dash");
    let out = r.git(&["push", "-q", "origin", "main"]);
    assert!(!out.status.success(), "push must be blocked");
    assert!(stderr(&out).contains("push blocked"), "{}", stderr(&out));
}

#[test]
fn pre_commit_sanitize_rewrites_a_file_named_dash() {
    let r = Repo::new();
    r.install(&["--mode", "sanitize"]);
    r.write("-", &format!("token {TOKEN}\n"));
    r.git(&["add", "--", "-"]);
    commit_ok(&r, "dash");
    let committed = r.git(&["show", "HEAD:-"]);
    let committed = String::from_utf8_lossy(&committed.stdout);
    assert!(committed.starts_with("token "), "{committed}");
    assert!(
        !committed.contains(TOKEN),
        "original committed: {committed}"
    );
}

#[test]
fn pre_commit_scan_checks_renamed_files() {
    let r = Repo::new();
    let body = "line one of a config\nline two of a config\nline three\nline four\n";
    r.write("cfg.txt", body);
    r.git(&["add", "."]);
    commit_ok(&r, "base");
    r.install(&[]);
    r.git(&["mv", "cfg.txt", "cfg2.txt"]);
    r.write("cfg2.txt", &format!("{body}token {TOKEN}\n"));
    r.git(&["add", "cfg2.txt"]);
    let status = r.git(&["diff", "--cached", "--name-status"]);
    assert!(
        String::from_utf8_lossy(&status.stdout).starts_with('R'),
        "test needs a rename: {}",
        String::from_utf8_lossy(&status.stdout)
    );
    commit_blocked(&r, "rename");
}

/// The commit takes the staged blob, so that is what must be scanned: a
/// secret staged and then removed from the working tree is still committed.
#[test]
fn pre_commit_scan_checks_staged_content_not_the_working_tree() {
    let r = Repo::new();
    r.install(&[]);
    r.write("a.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "a.txt"]);
    r.write("a.txt", "clean now\n");
    commit_blocked(&r, "staged secret");
}

#[test]
fn pre_commit_scan_ignores_unstaged_secrets() {
    let r = Repo::new();
    r.install(&[]);
    r.write("a.txt", "clean\n");
    r.git(&["add", "a.txt"]);
    r.write("a.txt", &format!("token {TOKEN}\n"));
    commit_ok(&r, "clean staged");
}

/// A relative `-s` path names a file in the repository, wherever the hook
/// runs its scan from.
#[test]
fn pre_commit_scan_resolves_a_relative_secrets_file_from_the_repo_root() {
    let r = Repo::new();
    r.write(
        "team-secrets.yaml",
        "- pattern: Zq9TeamCanary77\n  kind: literal\n  category: custom:canary\n",
    );
    r.install(&["-s", "team-secrets.yaml"]);
    r.write("notes/a.txt", "says Zq9TeamCanary77 here\n");
    r.git(&["add", "notes/a.txt"]);
    commit_blocked(&r, "custom literal");
}

#[test]
fn pre_push_scan_blocks_a_secret_removed_in_a_later_commit() {
    let r = Repo::new();
    let remote = r.home.join("remote.git");
    assert!(r
        .cmd("git")
        .args(["init", "-q", "--bare"])
        .arg(&remote)
        .output()
        .unwrap()
        .status
        .success());
    r.git(&["remote", "add", "origin", remote.to_str().unwrap()]);
    r.install(&["--hook", "pre-push"]);
    r.write("a.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "."]);
    commit_ok(&r, "add secret");
    r.write("a.txt", "removed\n");
    r.git(&["add", "."]);
    commit_ok(&r, "remove secret");
    let out = r.git(&["push", "-q", "origin", "main"]);
    assert!(!out.status.success(), "push must be blocked");
    assert!(stderr(&out).contains("push blocked"), "{}", stderr(&out));
}

#[test]
fn pre_push_scan_allows_a_clean_push_and_scans_only_new_commits() {
    let r = Repo::new();
    let remote = r.home.join("remote.git");
    assert!(r
        .cmd("git")
        .args(["init", "-q", "--bare"])
        .arg(&remote)
        .output()
        .unwrap()
        .status
        .success());
    r.git(&["remote", "add", "origin", remote.to_str().unwrap()]);
    // Already on the remote before the hook exists: not this push's concern.
    r.write("old.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "."]);
    commit_ok(&r, "old");
    assert!(r.git(&["push", "-q", "origin", "main"]).status.success());
    r.install(&["--hook", "pre-push"]);
    r.write("new.txt", "clean\n");
    r.git(&["add", "."]);
    commit_ok(&r, "new");
    let out = r.git(&["push", "-q", "origin", "main"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn pre_commit_sanitize_leaves_symlinks_alone() {
    let r = Repo::new();
    r.install(&["--mode", "sanitize"]);
    r.write("target.txt", "plain\n");
    std::os::unix::fs::symlink("target.txt", r.dir.join("link.txt")).unwrap();
    r.write("leak.txt", &format!("token {TOKEN}\n"));
    r.git(&["add", "."]);
    commit_ok(&r, "with link");
    let meta = fs::symlink_metadata(r.dir.join("link.txt")).unwrap();
    assert!(meta.file_type().is_symlink(), "link must stay a symlink");
    let committed = r.git(&["show", "HEAD:leak.txt"]);
    assert!(!String::from_utf8_lossy(&committed.stdout).contains(TOKEN));
}
