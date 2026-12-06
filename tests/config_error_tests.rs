//! A config file that exists but cannot be parsed stops the run. It used to
//! be ignored with a warning, so a broken `strict: true` or `exclude_path`
//! silently stopped applying.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

const BROKEN: &str = "strict: true\nexclude_path: [unterminated\n";

fn run(dir: &Path, args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
    cmd.current_dir(dir)
        .args(args)
        .env_remove("SCOUR_SECRETS_NO_SETTINGS")
        .env_remove("SCOUR_SECRETS_NO_CONFIG")
        .env_remove("SCOUR_SECRETS_CONFIG")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("cfg"))
        .env("APPDATA", dir.join("cfg"));
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn assert_config_error(out: &Output, file: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("could not parse") && stderr.contains(file),
        "stderr: {stderr}"
    );
    assert!(out.stdout.is_empty(), "nothing sanitized on a config error");
}

#[test]
fn unparseable_project_config_is_an_error() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".scour-secrets.yaml"), BROKEN).unwrap();
    fs::write(dir.path().join("in.txt"), "contact alice@corp.com\n").unwrap();
    let out = run(dir.path(), &["in.txt", "-o", "-", "--no-write-back"], &[]);
    assert_config_error(&out, ".scour-secrets.yaml");
}

#[test]
fn unparseable_explicit_project_config_is_an_error() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("custom.yaml");
    fs::write(&cfg, BROKEN).unwrap();
    fs::write(dir.path().join("in.txt"), "contact alice@corp.com\n").unwrap();
    let out = run(
        dir.path(),
        &["in.txt", "-o", "-", "--no-write-back"],
        &[("SCOUR_SECRETS_CONFIG", &cfg)],
    );
    assert_config_error(&out, "custom.yaml");
}

#[test]
fn unparseable_settings_file_is_an_error() {
    let dir = tempdir().unwrap();
    let settings_dir = dir.path().join("cfg").join("scour-secrets");
    fs::create_dir_all(&settings_dir).unwrap();
    fs::write(settings_dir.join("settings.yaml"), BROKEN).unwrap();
    fs::write(dir.path().join("in.txt"), "contact alice@corp.com\n").unwrap();
    let out = run(dir.path(), &["in.txt", "-o", "-", "--no-write-back"], &[]);
    assert_config_error(&out, "settings.yaml");
}

#[test]
fn show_config_reports_an_unparseable_project_config() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".scour-secrets.yaml"), BROKEN).unwrap();
    let out = run(dir.path(), &["show-config"], &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains(".scour-secrets.yaml"), "stderr: {stderr}");
}

#[test]
fn a_valid_project_config_still_applies() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(".scour-secrets.yaml"),
        "fail_on_match: true\n",
    )
    .unwrap();
    fs::write(dir.path().join("in.txt"), "contact alice@corp.com\n").unwrap();
    let out = run(dir.path(), &["in.txt", "-o", "-", "--no-write-back"], &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "fail_on_match from the config applies: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn missing_explicit_project_config_is_an_error() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("nope.yaml");
    fs::write(dir.path().join("in.txt"), "contact alice@corp.com\n").unwrap();
    for args in [
        &["in.txt", "-o", "-", "--no-write-back"][..],
        &["show-config"][..],
    ] {
        let out = run(dir.path(), args, &[("SCOUR_SECRETS_CONFIG", &missing)]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} stderr: {stderr}");
        assert!(
            stderr.contains("SCOUR_SECRETS_CONFIG") && stderr.contains("nope.yaml"),
            "{args:?} stderr: {stderr}"
        );
        assert!(out.stdout.is_empty() || args[0] == "show-config");
    }
}

#[test]
fn no_config_skips_a_missing_explicit_project_config() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("nope.yaml");
    fs::write(dir.path().join("in.txt"), "contact alice@corp.com\n").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
    let out = cmd
        .current_dir(dir.path())
        .args(["in.txt", "-o", "-", "--no-write-back"])
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_NO_CONFIG", "1")
        .env("SCOUR_SECRETS_CONFIG", &missing)
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
