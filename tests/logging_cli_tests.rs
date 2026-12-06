//! Log format and level reach every sanitize run: the default mode, `scan`,
//! and the settings layers. An explicit `--log-level` beats
//! `SCOUR_SECRETS_LOG`, which beats a settings-file `log_level`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn write_inputs(dir: &Path) {
    fs::write(dir.join("input.log"), "prefix SUPERSECRET suffix\n").unwrap();
    fs::write(
        dir.join("secrets.yaml"),
        "- pattern: SUPERSECRET\n  kind: literal\n  category: custom:token\n  label: token\n",
    )
    .unwrap();
}

/// Run the binary in `dir` with the global settings file skipped, so only
/// the flags, the environment and `dir`'s project config apply.
fn run(dir: &Path, args: &[&str], env_log: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
    cmd.current_dir(dir)
        .args(args)
        .args(["-s", "secrets.yaml", "input.log"])
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env_remove("SCOUR_SECRETS_LOG");
    if let Some(level) = env_log {
        cmd.env("SCOUR_SECRETS_LOG", level);
    }
    cmd.output().unwrap()
}

fn json_log_lines(out: &Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("level").is_some())
        .collect()
}

fn has_level(out: &Output, level: &str) -> bool {
    json_log_lines(out)
        .iter()
        .any(|v| v["level"].as_str() == Some(level))
}

#[test]
fn scan_honours_log_format_and_level() {
    let dir = tempdir().unwrap();
    write_inputs(dir.path());
    let out = run(
        dir.path(),
        &["scan", "--log-format", "json", "--log-level", "info"],
        None,
    );
    assert_eq!(out.status.code(), Some(2), "scan finds the secret");
    assert!(
        has_level(&out, "INFO"),
        "expected JSON INFO logs, got stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn log_level_flag_beats_env() {
    let dir = tempdir().unwrap();
    write_inputs(dir.path());
    let out = run(
        dir.path(),
        &["-n", "--log-format", "json", "--log-level", "info"],
        Some("error"),
    );
    assert!(out.status.success());
    assert!(
        has_level(&out, "INFO"),
        "the flag must beat SCOUR_SECRETS_LOG"
    );
}

#[test]
fn env_beats_settings_log_level() {
    let dir = tempdir().unwrap();
    write_inputs(dir.path());
    fs::write(
        dir.path().join(".scour-secrets.yaml"),
        "log_format: json\nlog_level: info\n",
    )
    .unwrap();

    let from_settings = run(dir.path(), &["-n"], None);
    assert!(from_settings.status.success());
    assert!(
        has_level(&from_settings, "INFO"),
        "settings log_format/log_level must apply, got stderr:\n{}",
        String::from_utf8_lossy(&from_settings.stderr)
    );

    let env_wins = run(dir.path(), &["-n"], Some("error"));
    assert!(env_wins.status.success());
    assert!(
        !has_level(&env_wins, "INFO"),
        "SCOUR_SECRETS_LOG must beat the settings-file log_level"
    );
}
