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

/// Encrypt `plaintext` to `dir/secrets.yaml.enc` with `password`.
fn encrypt_secrets(dir: &std::path::Path, plaintext: &str, password: &str) -> std::path::PathBuf {
    let plain = dir.join("secrets.yaml");
    let enc = dir.join("secrets.yaml.enc");
    fs::write(&plain, plaintext).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args(["encrypt", plain.to_str().unwrap(), enc.to_str().unwrap()])
        .env("SCOUR_SECRETS_PASSWORD", password)
        .env("SCOUR_SECRETS_LOG", "error")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    enc
}

#[test]
fn enc_suffix_is_decrypted_without_the_flag() {
    let dir = tempdir().unwrap();
    let enc = encrypt_secrets(
        dir.path(),
        "- pattern: SUPERSECRET\n  kind: literal\n  category: custom:token\n  label: token\n",
        "correct horse",
    );
    let input = dir.path().join("in.txt");
    fs::write(&input, "x SUPERSECRET y\n").unwrap();

    for cmd in [&[][..], &["scan"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
            .args(cmd)
            .args([input.to_str().unwrap(), "-s", enc.to_str().unwrap()])
            .args(if cmd.is_empty() {
                &["-o", "-"][..]
            } else {
                &[][..]
            })
            .env("SCOUR_SECRETS_PASSWORD", "correct horse")
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env("SCOUR_SECRETS_LOG", "error")
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if cmd.is_empty() {
            assert!(out.status.success(), "stderr: {stderr}");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(!stdout.contains("SUPERSECRET"), "got: {stdout}");
        } else {
            assert_eq!(
                out.status.code(),
                Some(2),
                "scan finds it; stderr: {stderr}"
            );
        }
    }
}
