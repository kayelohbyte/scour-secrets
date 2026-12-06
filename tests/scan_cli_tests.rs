//! `scan` accepts the default mode's detection and display flags.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

fn write_secrets(dir: &Path) {
    fs::write(
        dir.join("secrets.yaml"),
        "- pattern: SUPERSECRET\n  kind: literal\n  category: custom:token\n  label: token\n",
    )
    .unwrap();
}

fn scan(dir: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .current_dir(dir)
        .arg("scan")
        .args(["-s", "secrets.yaml"])
        .args(args)
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env_remove("SCOUR_SECRETS_LOG")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn scan_quiet_prints_no_summary() {
    let dir = tempdir().unwrap();
    write_secrets(dir.path());
    fs::write(dir.path().join("in.log"), "x SUPERSECRET y\n").unwrap();

    let loud = scan(dir.path(), &["in.log"], None);
    let quiet = scan(dir.path(), &["--quiet", "in.log"], None);
    assert_eq!(loud.status.code(), Some(2));
    assert_eq!(quiet.status.code(), Some(2), "--quiet keeps the exit code");
    let loud_err = String::from_utf8_lossy(&loud.stderr);
    let quiet_err = String::from_utf8_lossy(&quiet.stderr);
    assert!(loud_err.contains("Matched:"), "got:\n{loud_err}");
    assert!(!quiet_err.contains("Matched:"), "got:\n{quiet_err}");
}

#[test]
fn scan_format_routes_stdin_to_structured_processor() {
    let dir = tempdir().unwrap();
    write_secrets(dir.path());
    let out = scan(
        dir.path(),
        &["-f", "json"],
        Some("{\"a\":\"SUPERSECRET\"}\n"),
    );
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("structured stdin (json)"), "got:\n{err}");
}

#[test]
fn scan_findings_takes_an_optional_path() {
    let dir = tempdir().unwrap();
    write_secrets(dir.path());
    fs::write(dir.path().join("in.log"), "x SUPERSECRET y\n").unwrap();

    let to_file = scan(dir.path(), &["in.log", "--findings", "out.ndjson"], None);
    assert_eq!(to_file.status.code(), Some(2));
    let ndjson = fs::read_to_string(dir.path().join("out.ndjson")).unwrap();
    assert!(ndjson.contains("\"type\":\"summary\""), "got:\n{ndjson}");
    assert!(
        !String::from_utf8_lossy(&to_file.stdout).contains("\"type\""),
        "findings went to the file, not stdout"
    );

    let to_stdout = scan(dir.path(), &["in.log", "--findings"], None);
    assert_eq!(to_stdout.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&to_stdout.stdout).contains("\"type\":\"summary\""));
}

/// Exit 2 means "matches found": a usage error exits 1 so CI cannot read a
/// typo as a finding. Help and version exit 0.
#[test]
fn usage_errors_exit_1_not_2() {
    let dir = tempdir().unwrap();
    write_secrets(dir.path());
    let out = scan(dir.path(), &["--no-such-flag"], None);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--no-such-flag"));
    for args in [&["--help"][..], &["--version"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
    }
}
