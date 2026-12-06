use crate::cli_args::{HookMode, HookType, InstallHookArgs};
use scour_secrets::atomic_write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

// ─── install-hook implementation ─────────────────────────────────────────────

/// Sentinel embedded in every installed hook so we can identify and remove it.
pub(crate) const HOOK_MARKER: &str = "# installed-by: scour-secrets";

/// Minimum version string embedded in the hook for runtime compatibility checks.
const HOOK_MIN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run `git <args>` and return trimmed stdout, or an error string.
fn git_output(args: &[&str]) -> Result<String, String> {
    let out = process::Command::new("git")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Returns the per-user scour-secrets config directory.
///
/// - **Windows**: `%APPDATA%\scour-secrets\` (falls back to `%USERPROFILE%\.config\scour-secrets\`).
/// - **Unix/macOS**: `$XDG_CONFIG_HOME/scour-secrets/` (falls back to `~/.config/scour-secrets/`).
pub(crate) fn sanitize_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        // Prefer %APPDATA% (roaming profile — survives account moves).
        // Fall back to %USERPROFILE%\.config to match XDG-like tooling in Git Bash.
        let base = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::var("USERPROFILE")
                    .map(|p| PathBuf::from(p).join(".config"))
                    .unwrap_or_else(|_| PathBuf::from("."))
            });
        return base.join("scour-secrets");
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config")
            });
        base.join("scour-secrets")
    }
}

/// Returns the path to the global default secrets file.
/// Auto-loaded when no explicit `--secrets-file` is given.
pub(crate) fn global_default_secrets_path() -> PathBuf {
    sanitize_config_dir().join("secrets.yaml")
}

/// Returns the path to the global settings file.
pub(crate) fn global_settings_path() -> PathBuf {
    sanitize_config_dir().join("settings.yaml")
}

/// Locate the .git/hooks directory for the current repository.
pub(crate) fn find_project_hooks_dir() -> Result<PathBuf, (String, i32)> {
    let git_dir = git_output(&["rev-parse", "--git-dir"])
        .map_err(|_| ("not inside a git repository".to_string(), 1))?;
    Ok(PathBuf::from(git_dir).join("hooks"))
}

/// Locate the global git hooks directory.
///
/// Uses `git config --global core.hooksPath` if set (recommended on all
/// platforms). Otherwise falls back to the platform-specific default:
///
/// - **Windows**: `%APPDATA%\git\hooks` (falls back to `%USERPROFILE%\.config\git\hooks`).
/// - **Unix/macOS**: `$XDG_CONFIG_HOME/git/hooks` → `~/.config/git/hooks`.
pub(crate) fn find_global_hooks_dir() -> Result<PathBuf, (String, i32)> {
    if let Ok(p) = git_output(&["config", "--global", "core.hooksPath"]) {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::var("USERPROFILE")
                    .map(|p| PathBuf::from(p).join(".config"))
                    .unwrap_or_else(|_| PathBuf::from("."))
            });
        return Ok(base.join("git").join("hooks"));
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(".config")
            });
        Ok(base.join("git").join("hooks"))
    }
}

/// Find the root of the current git repository (the directory containing .git).
pub(crate) fn find_git_root() -> Result<PathBuf, (String, i32)> {
    git_output(&["rev-parse", "--show-toplevel"])
        .map(PathBuf::from)
        .map_err(|_| ("not inside a git repository".to_string(), 1))
}

/// Shell-quote a string value for safe embedding in a POSIX sh script.
pub(crate) fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build the sanitize flags string for the hook invocation, based on the
/// configured options.  Values are shell-quoted so paths with spaces work.
pub(crate) fn build_hook_flags(args: &InstallHookArgs) -> String {
    let mut flags: Vec<String> = Vec::new();
    if !args.app.is_empty() {
        flags.push(format!("--app {}", sh_quote(&args.app.join(","))));
    }
    if let Some(ref s) = args.secrets_file {
        flags.push(format!("-s {}", sh_quote(&s.to_string_lossy())));
    }
    flags.join(" ")
}

/// The scan step shared by the scan hooks: run a dry-run scan over the
/// NUL-delimited list in `$_tmp/files` and set `EXIT`.
///
/// `xargs` rewrites a child's exit status (2 becomes 1 on BSD, 123 on GNU),
/// so "secrets found" cannot be read from its status. A wrapper shell
/// records it as the marker file `$_tmp/found` instead; any other non-zero
/// status is a failure. The flags stay outside the wrapper's script, so
/// their shell quoting is unchanged.
fn scan_invocation(flags: &str, indent: &str) -> String {
    [
        "# shellcheck disable=SC2016,SC2086".to_string(),
        "SCOUR_SECRETS_FOUND=\"$_tmp/found\" xargs -0 sh -c \\".to_string(),
        "  '\"$@\"; rc=$?; if [ \"$rc\" -eq 2 ]; then : > \"$SCOUR_SECRETS_FOUND\"; exit 0; fi; exit \"$rc\"' \\"
            .to_string(),
        format!("  scour-hook scour-secrets --dry-run --fail-on-match {flags} < \"$_tmp/files\""),
        "EXIT=$?".to_string(),
    ]
    .iter()
    .map(|l| format!("{indent}{l}"))
    .collect::<Vec<_>>()
    .join("\n")
}

/// Build the complete POSIX sh hook script for pre-commit scan mode.
pub(crate) fn hook_script_pre_commit_scan(flags: &str) -> String {
    format!(
        r#"#!/bin/sh
{marker}
# requires scour-secrets >= {min_version}
# Scans staged files for secrets before each commit.
# Skip for one commit:  SCOUR_SECRETS_SKIP=1 git commit ...
# Uninstall:            scour-secrets install-hook --remove

[ "${{SCOUR_SECRETS_SKIP:-0}}" = "1" ] && exit 0

STAGED=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null)
[ -z "$STAGED" ] && exit 0

if ! command -v scour-secrets >/dev/null 2>&1; then
  printf 'scour-secrets: not found in PATH — hook skipped\n' >&2
  exit 0
fi

_ver=$(scour-secrets --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
_req="{min_version}"
if [ -n "$_ver" ] && [ "$(printf '%s\n' "$_req" "$_ver" | sort -V | head -1)" != "$_req" ]; then
  printf 'scour-secrets: hook requires >= %s but found %s — update with: cargo install scour-secrets\n' "$_req" "$_ver" >&2
  exit 1
fi

_tmp=$(mktemp -d "${{TMPDIR:-/tmp}}/scour-secrets-hook.XXXXXX") || exit 1
trap 'rm -rf "$_tmp"' EXIT
git diff --cached --name-only -z --diff-filter=ACM > "$_tmp/files"

{run_scan}

if [ -e "$_tmp/found" ]; then
  printf '\nscour-secrets: secrets detected in staged files — commit blocked.\n' >&2
  printf '  Sanitize the file(s), then re-stage and commit.\n' >&2
  printf '  Skip once with:  SCOUR_SECRETS_SKIP=1 git commit ...\n' >&2
  exit 1
fi
if [ "$EXIT" -ne 0 ]; then
  printf 'scour-secrets: scan failed (exit %d) — commit blocked.\n' "$EXIT" >&2
  printf '  Skip once with:  SCOUR_SECRETS_SKIP=1 git commit ...\n' >&2
  exit 1
fi
exit 0
"#,
        marker = HOOK_MARKER,
        min_version = HOOK_MIN_VERSION,
        run_scan = scan_invocation(flags, ""),
    )
}

/// Build the complete POSIX sh hook script for pre-commit sanitize mode.
fn hook_script_pre_commit_sanitize(flags: &str) -> String {
    format!(
        r#"#!/bin/sh
{marker}
# requires scour-secrets >= {min_version}
# Sanitizes staged files in place before each commit, then re-stages them.
# WARNING: the committed content will differ from what you typed.
# Skip for one commit:  SCOUR_SECRETS_SKIP=1 git commit ...
# Uninstall:            scour-secrets install-hook --remove

[ "${{SCOUR_SECRETS_SKIP:-0}}" = "1" ] && exit 0

STAGED=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null)
[ -z "$STAGED" ] && exit 0

if ! command -v scour-secrets >/dev/null 2>&1; then
  printf 'scour-secrets: not found in PATH — hook skipped\n' >&2
  exit 0
fi

_ver=$(scour-secrets --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
_req="{min_version}"
if [ -n "$_ver" ] && [ "$(printf '%s\n' "$_req" "$_ver" | sort -V | head -1)" != "$_req" ]; then
  printf 'scour-secrets: hook requires >= %s but found %s — update with: cargo install scour-secrets\n' "$_req" "$_ver" >&2
  exit 1
fi

_tmp=$(mktemp -d "${{TMPDIR:-/tmp}}/scour-secrets-hook.XXXXXX") || exit 1
trap 'rm -rf "$_tmp"' EXIT
git diff --cached --name-only -z --diff-filter=ACM > "$_tmp/files"

# Rewrite each staged file with its sanitized version, then re-stage it.
# shellcheck disable=SC2086
xargs -0 scour-secrets --in-place {flags} < "$_tmp/files"

EXIT=$?
if [ "$EXIT" -ne 0 ]; then
  printf 'scour-secrets: failed to sanitize staged files (exit %d) — commit blocked\n' "$EXIT" >&2
  exit 1
fi

xargs -0 git add -- < "$_tmp/files" || exit 1
exit 0
"#,
        marker = HOOK_MARKER,
        min_version = HOOK_MIN_VERSION,
        flags = flags,
    )
}

/// Build the complete POSIX sh hook script for pre-push scan mode.
fn hook_script_pre_push_scan(flags: &str) -> String {
    format!(
        r#"#!/bin/sh
{marker}
# requires scour-secrets >= {min_version}
# Scans files changed in commits about to be pushed for secrets.
# Skip for one push:  SCOUR_SECRETS_SKIP=1 git push ...
# Uninstall:          scour-secrets install-hook --hook pre-push --remove

[ "${{SCOUR_SECRETS_SKIP:-0}}" = "1" ] && exit 0

if ! command -v scour-secrets >/dev/null 2>&1; then
  printf 'scour-secrets: not found in PATH — hook skipped\n' >&2
  exit 0
fi

_ver=$(scour-secrets --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
_req="{min_version}"
if [ -n "$_ver" ] && [ "$(printf '%s\n' "$_req" "$_ver" | sort -V | head -1)" != "$_req" ]; then
  printf 'scour-secrets: hook requires >= %s but found %s — update with: cargo install scour-secrets\n' "$_req" "$_ver" >&2
  exit 1
fi

_tmp=$(mktemp -d "${{TMPDIR:-/tmp}}/scour-secrets-hook.XXXXXX") || exit 1
trap 'rm -rf "$_tmp"' EXIT

while IFS=' ' read -r local_ref local_sha remote_ref remote_sha; do
  # Skip branch deletions.
  [ "$local_sha" = "0000000000000000000000000000000000000000" ] && continue

  if [ "$remote_sha" = "0000000000000000000000000000000000000000" ]; then
    # New remote branch: every file touched by a commit no remote has yet.
    FILES=$(git -c core.quotePath=false log --name-only --format= "$local_sha" --not --remotes 2>/dev/null | sort -u)
  else
    FILES=$(git -c core.quotePath=false diff --name-only "$remote_sha" "$local_sha" 2>/dev/null)
  fi

  [ -z "$FILES" ] && continue

  # NUL-delimited list of the files that exist on disk. It goes through a
  # file: a shell variable cannot hold NUL bytes.
  printf '%s\n' "$FILES" | while IFS= read -r f; do
    if [ -f "$f" ]; then printf '%s\0' "$f"; fi
  done > "$_tmp/files"
  [ -s "$_tmp/files" ] || continue

{run_scan}

  if [ -e "$_tmp/found" ]; then
    printf '\nscour-secrets: secrets detected — push blocked.\n' >&2
    printf '  Skip once with:  SCOUR_SECRETS_SKIP=1 git push ...\n' >&2
    exit 1
  fi
  if [ "$EXIT" -ne 0 ]; then
    printf 'scour-secrets: scan failed (exit %d) — push blocked.\n' "$EXIT" >&2
    printf '  Skip once with:  SCOUR_SECRETS_SKIP=1 git push ...\n' >&2
    exit 1
  fi
done
exit 0
"#,
        marker = HOOK_MARKER,
        min_version = HOOK_MIN_VERSION,
        run_scan = scan_invocation(flags, "  "),
    )
}

pub(crate) fn build_hook_script(args: &InstallHookArgs) -> String {
    let flags = build_hook_flags(args);
    match (&args.hook, &args.mode) {
        (HookType::PreCommit, HookMode::Scan) => hook_script_pre_commit_scan(&flags),
        (HookType::PreCommit, HookMode::Sanitize) => hook_script_pre_commit_sanitize(&flags),
        (HookType::PrePush, _) => hook_script_pre_push_scan(&flags),
    }
}

/// Check for known hook frameworks (husky, lefthook, pre-commit) in the repo
/// root.  Returns the path to the target hook file if the framework handles
/// the write itself (husky), or `None` with a printed advisory for frameworks
/// that require manual config edits (lefthook, pre-commit).
fn detect_framework_hooks_dir(repo_root: &Path, hook_name: &str) -> Option<PathBuf> {
    // ── husky ────────────────────────────────────────────────────────────────
    let husky_dir = repo_root.join(".husky");
    if husky_dir.is_dir() {
        eprintln!("Detected husky — writing to .husky/{hook_name}");
        return Some(husky_dir);
    }

    // ── lefthook ─────────────────────────────────────────────────────────────
    let lefthook_files = ["lefthook.yml", "lefthook.yaml", "lefthook.toml"];
    if lefthook_files.iter().any(|f| repo_root.join(f).exists()) {
        eprintln!("Detected lefthook — add the following to your lefthook config manually:");
        eprintln!();
        eprintln!("  {hook_name}:");
        eprintln!("    commands:");
        eprintln!("      scour-secrets:");
        eprintln!("        run: scour-secrets --dry-run --fail-on-match {{staged_files}}");
        eprintln!("        glob: '*.{{yaml,yml,json,toml,env,conf,rb,py,go,ts,js}}'");
        eprintln!();
        eprintln!("Then re-run `scour-secrets install-hook` without the lefthook config to install a fallback raw hook,");
        eprintln!("or skip and rely on lefthook alone.");
    }

    // ── pre-commit framework ─────────────────────────────────────────────────
    let precommit_cfg = ["pre-commit-config.yaml", "pre-commit-config.yml"]
        .iter()
        .map(|f| repo_root.join(format!(".{f}")))
        .find(|p| p.exists());
    if precommit_cfg.is_some() {
        eprintln!("Detected pre-commit framework — add the following to .pre-commit-config.yaml manually:");
        eprintln!();
        eprintln!("  - repo: local");
        eprintln!("    hooks:");
        eprintln!("      - id: scour-secrets-scan");
        eprintln!("        name: Scan for secrets (scour-secrets)");
        eprintln!("        entry: scour-secrets --dry-run --fail-on-match");
        eprintln!("        language: system");
        eprintln!("        pass_filenames: true");
        eprintln!();
    }

    None
}

/// Remove a hook installed by `scour-secrets install-hook`.
/// If the file only contains the scour-secrets hook (single hook), the file is
/// deleted.  If it was appended to an existing hook, the scour-secrets block is
/// excised and the rest of the file is preserved.
pub(crate) fn remove_hook(hook_path: &Path, _hook_name: &str) -> Result<(), (String, i32)> {
    if !hook_path.exists() {
        eprintln!("No hook found at {}", hook_path.display());
        return Ok(());
    }
    let content = fs::read_to_string(hook_path)
        .map_err(|e| (format!("failed to read {}: {e}", hook_path.display()), 1))?;

    if !content.contains(HOOK_MARKER) {
        return Err((
            format!(
                "{} was not installed by sanitize (marker not found) — not removing.\n\
                 Delete it manually if you want to remove it.",
                hook_path.display()
            ),
            1,
        ));
    }

    // Count meaningful lines that appear *before* the scour-secrets marker.
    // If there are none (only a shebang or whitespace before our block),
    // the file is entirely ours and should be deleted outright.
    let lines_before_marker = content
        .lines()
        .take_while(|l| !l.contains(HOOK_MARKER))
        .filter(|l| !l.trim().is_empty() && *l != "#!/bin/sh")
        .count();

    if lines_before_marker == 0 {
        fs::remove_file(hook_path)
            .map_err(|e| (format!("failed to remove {}: {e}", hook_path.display()), 1))?;
        println!("Removed {}", hook_path.display());
    } else {
        // Another hook owns this file — excise only our block (from the
        // marker line to end-of-file) and leave the rest intact.
        let trimmed = content
            .lines()
            .take_while(|l| !l.contains(HOOK_MARKER))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(hook_path, trimmed.trim_end().to_string() + "\n")
            .map_err(|e| (format!("failed to write {}: {e}", hook_path.display()), 1))?;
        println!("Removed scour-secrets block from {}", hook_path.display());
    }

    Ok(())
}

pub(crate) fn run_install_hook(args: &InstallHookArgs) -> Result<(), (String, i32)> {
    let hook_name = args.hook.hook_name();

    // ── determine target hooks directory ─────────────────────────────────────
    let hooks_dir = if args.global {
        find_global_hooks_dir()?
    } else {
        // Check for known frameworks first; they may redirect the write path.
        let repo_root = find_git_root()?;
        let framework_dir = detect_framework_hooks_dir(&repo_root, hook_name);
        framework_dir.unwrap_or_else(|| {
            find_project_hooks_dir().unwrap_or_else(|_| repo_root.join(".git").join("hooks"))
        })
    };

    let hook_path = hooks_dir.join(hook_name);

    // ── remove mode ───────────────────────────────────────────────────────────
    if args.remove {
        return remove_hook(&hook_path, hook_name);
    }

    // ── dry-run ───────────────────────────────────────────────────────────────
    let script = build_hook_script(args);
    if args.dry_run {
        println!("# Would write to: {}", hook_path.display());
        println!("{script}");
        return Ok(());
    }

    // ── check for pre-existing hook ───────────────────────────────────────────
    if hook_path.exists() && !args.force {
        let existing = fs::read_to_string(&hook_path).unwrap_or_default();
        if !existing.contains(HOOK_MARKER) {
            return Err((
                format!(
                    "{} already exists and was not installed by scour-secrets.\n\
                     Inspect it first, then use --force to overwrite.",
                    hook_path.display()
                ),
                1,
            ));
        }
        // Our hook — update in place (fall through to write).
    }

    // ── write the hook ────────────────────────────────────────────────────────
    fs::create_dir_all(&hooks_dir)
        .map_err(|e| (format!("failed to create {}: {e}", hooks_dir.display()), 1))?;

    // Write atomically (temp file + rename) so a mid-write crash never leaves
    // a zeroed hook that silently passes all commits.
    atomic_write(&hook_path, script.as_bytes())
        .map_err(|e| (format!("failed to write {}: {e}", hook_path.display()), 1))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| (format!("failed to chmod {}: {e}", hook_path.display()), 1))?;
    }

    // ── success output ────────────────────────────────────────────────────────
    let mode_label = match args.mode {
        HookMode::Scan => "scan — blocks commit on detection (staged files not modified)",
        HookMode::Sanitize => "sanitize — modifies staged files in place before committing",
    };
    println!("Installed {hook_name} hook → {}", hook_path.display());
    println!("  Mode:     {mode_label}");
    println!("  Patterns: {}", global_default_secrets_path().display());
    if !args.app.is_empty() {
        println!("  Apps:     {}", args.app.join(","));
    }
    if let Some(ref s) = args.secrets_file {
        println!("  Secrets:  {}", s.display());
    }
    println!();
    println!("Skip one commit:  SCOUR_SECRETS_SKIP=1 git commit ...");
    let remove_extra = if args.global { " --global" } else { "" };
    let hook_extra = if args.hook == HookType::PrePush {
        " --hook pre-push"
    } else {
        ""
    };
    println!("Uninstall:        scour-secrets install-hook --remove{hook_extra}{remove_extra}");

    #[cfg(windows)]
    println!(
        "\nNote: the hook script uses POSIX sh syntax and requires Git for Windows \
         (Git Bash) to execute. It will not run under cmd.exe or PowerShell directly."
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_args::{HookMode, HookType};

    // ── sh_quote ─────────────────────────────────────────────────────────────

    #[test]
    fn sh_quote_plain_string() {
        assert_eq!(sh_quote("hello"), "'hello'");
    }

    #[test]
    fn sh_quote_string_with_spaces() {
        assert_eq!(sh_quote("/path/to my/file.yaml"), "'/path/to my/file.yaml'");
    }

    #[test]
    fn sh_quote_string_with_single_quote() {
        // The standard POSIX sh escaping: ' → '\''
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn sh_quote_multiple_single_quotes() {
        assert_eq!(sh_quote("a'b'c"), "'a'\\''b'\\''c'");
    }

    #[test]
    fn sh_quote_empty_string() {
        assert_eq!(sh_quote(""), "''");
    }

    #[test]
    fn sh_quote_special_shell_chars_do_not_escape() {
        // Dollar signs, backticks, etc. are safe inside single quotes.
        assert_eq!(sh_quote("$VAR`cmd`"), "'$VAR`cmd`'");
    }

    // ── build_hook_flags ─────────────────────────────────────────────────────

    fn base_args() -> InstallHookArgs {
        InstallHookArgs {
            hook: HookType::PreCommit,
            mode: HookMode::Scan,
            global: false,
            force: false,
            remove: false,
            app: vec![],
            secrets_file: None,
            dry_run: false,
        }
    }

    #[test]
    fn build_hook_flags_no_args() {
        let args = base_args();
        assert_eq!(build_hook_flags(&args), "");
    }

    #[test]
    fn build_hook_flags_with_app() {
        let args = InstallHookArgs {
            app: vec!["gitlab".into()],
            ..base_args()
        };
        assert_eq!(build_hook_flags(&args), "--app 'gitlab'");
    }

    #[test]
    fn install_hook_app_accepts_commas_and_repeats() {
        use crate::cli_args::{Cli, SubCommand};
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "scour-secrets",
            "install-hook",
            "--app",
            "gitlab,nginx",
            "--app",
            "kubernetes",
        ])
        .unwrap();
        let Some(SubCommand::InstallHook(args)) = cli.command else {
            panic!("expected install-hook");
        };
        assert_eq!(args.app, ["gitlab", "nginx", "kubernetes"]);
        assert_eq!(build_hook_flags(&args), "--app 'gitlab,nginx,kubernetes'");
    }

    #[test]
    fn build_hook_flags_with_secrets_file() {
        let args = InstallHookArgs {
            secrets_file: Some(PathBuf::from("/home/user/secrets.yaml")),
            ..base_args()
        };
        assert_eq!(build_hook_flags(&args), "-s '/home/user/secrets.yaml'");
    }

    #[test]
    fn build_hook_flags_with_secrets_file_with_spaces() {
        let args = InstallHookArgs {
            secrets_file: Some(PathBuf::from("/my secrets/file.yaml")),
            ..base_args()
        };
        assert_eq!(build_hook_flags(&args), "-s '/my secrets/file.yaml'");
    }

    #[test]
    fn build_hook_flags_app_and_secrets_file() {
        let args = InstallHookArgs {
            app: vec!["kubernetes".into()],
            secrets_file: Some(PathBuf::from("secrets.yaml")),
            ..base_args()
        };
        assert_eq!(
            build_hook_flags(&args),
            "--app 'kubernetes' -s 'secrets.yaml'"
        );
    }

    // ── sanitize_config_dir / global path helpers ─────────────────────────────
    // These tests exercise XDG/HOME behaviour which only applies on Unix.

    #[cfg(unix)]
    #[test]
    fn sanitize_config_dir_uses_xdg_config_home() {
        let _guard = crate::test_env_lock();
        std::env::set_var("XDG_CONFIG_HOME", "/tmp/xdg-test");
        let dir = sanitize_config_dir();
        std::env::remove_var("XDG_CONFIG_HOME");
        assert_eq!(dir, PathBuf::from("/tmp/xdg-test/scour-secrets"));
    }

    #[cfg(unix)]
    #[test]
    fn sanitize_config_dir_falls_back_to_home() {
        let _guard = crate::test_env_lock();
        std::env::remove_var("XDG_CONFIG_HOME");
        std::env::set_var("HOME", "/tmp/home-test");
        let dir = sanitize_config_dir();
        std::env::remove_var("HOME");
        assert_eq!(dir, PathBuf::from("/tmp/home-test/.config/scour-secrets"));
    }

    #[cfg(unix)]
    #[test]
    fn global_path_helpers_use_config_dir() {
        let _guard = crate::test_env_lock();
        std::env::set_var("XDG_CONFIG_HOME", "/tmp/xdg-test");
        let secrets = global_default_secrets_path();
        let settings = global_settings_path();
        std::env::remove_var("XDG_CONFIG_HOME");
        assert_eq!(
            secrets,
            PathBuf::from("/tmp/xdg-test/scour-secrets/secrets.yaml")
        );
        assert_eq!(
            settings,
            PathBuf::from("/tmp/xdg-test/scour-secrets/settings.yaml")
        );
    }
}
