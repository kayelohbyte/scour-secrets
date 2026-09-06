//! CLI tests for password resolution failure modes: when no password source is
//! available and stdin is not a terminal, the error must say how to supply one
//! instead of surfacing rpassword's raw OS error ("Device not configured").

use std::fs;
use std::process::{Command, Stdio};
use tempfile::tempdir;

fn run_no_password(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args(args)
        .stdin(Stdio::null()) // non-TTY: no prompt possible
        .env_remove("SCOUR_SECRETS_PASSWORD")
        .env("SCOUR_SECRETS_LOG", "error")
        .output()
        .unwrap()
}

#[test]
fn deterministic_without_password_fails_with_guidance() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("in.txt");
    let out = dir.path().join("out.txt");
    fs::write(&input, "hello\n").unwrap();

    let result = run_no_password(&[input.to_str().unwrap(), "-d", "-o", out.to_str().unwrap()]);

    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("SCOUR_SECRETS_PASSWORD") && stderr.contains("--password-file"),
        "error must name the non-interactive password sources, got: {stderr}"
    );
    assert!(
        stderr.contains("deterministic key"),
        "error must say what the password is for, got: {stderr}"
    );
    assert!(
        !stderr.contains("Device not configured"),
        "raw OS error must not surface, got: {stderr}"
    );
}

#[test]
fn encrypted_secrets_without_password_fails_with_guidance() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("in.txt");
    let secrets = dir.path().join("secrets.enc");
    fs::write(&input, "hello\n").unwrap();
    fs::write(&secrets, "not really encrypted").unwrap();

    let result = run_no_password(&[
        input.to_str().unwrap(),
        "-s",
        secrets.to_str().unwrap(),
        "--encrypted-secrets",
    ]);

    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("secrets decryption") && stderr.contains("SCOUR_SECRETS_PASSWORD"),
        "error must label the decryption ask and name the sources, got: {stderr}"
    );
    assert!(!stderr.contains("Device not configured"), "got: {stderr}");
}
