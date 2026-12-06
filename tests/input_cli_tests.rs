//! Which inputs a run reads, and where `--output -` may go.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("cfg"))
        .env("APPDATA", dir.join("cfg"))
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env_remove("SCOUR_SECRETS_CONFIG")
        .arg("--no-write-back")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// A pipe left open on stdin is not an input when paths are given: only
/// `-` reads it. Every OS behaves the same.
#[test]
fn piped_stdin_is_read_only_with_dash_when_paths_are_given() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "file alice@example.com\n").unwrap();

    let out = run(dir.path(), &["a.txt", "-o", "-"], "piped bob@example.com\n");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("file "), "{text}");
    assert!(!text.contains("piped"), "stdin was read: {text}");

    let out = run(
        dir.path(),
        &["a.txt", "-", "-o", "out"],
        "piped bob@example.com\n",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdin_out = fs::read_to_string(dir.path().join("out/input-sanitized.txt")).unwrap();
    assert!(stdin_out.starts_with("piped "), "{stdin_out}");
    assert!(!stdin_out.contains("bob@example.com"));
}

/// `--output -` with several inputs is an error, not a directory named `-`.
#[test]
fn output_dash_with_several_inputs_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "alice@example.com\n").unwrap();
    fs::write(dir.path().join("b.txt"), "bob@example.com\n").unwrap();
    let out = run(dir.path(), &["a.txt", "b.txt", "-o", "-"], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--output -"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !dir.path().join("-").exists(),
        "a directory named - was made"
    );
}

/// A streamed structured file (over `--max-structured-size`) that fails to
/// parse follows `--strict` like a buffered one: without it, a warning and a
/// text scan; with it, exit 1 and nothing written.
#[test]
fn streamed_structured_parse_errors_follow_strict() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("prof.yaml"),
        "- processor: jsonl\n  extensions: [\".jsonl\"]\n  fields:\n    - pattern: password\n      category: \"custom:password\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("a.jsonl"),
        "{\"password\":\"Hunter2Hunter2xx\"}\n{not json alice@example.com\n",
    )
    .unwrap();
    let args = [
        "a.jsonl",
        "--profile",
        "prof.yaml",
        "--max-structured-size",
        "10",
        "-o",
        "-",
    ];

    let out = run(dir.path(), &args, "");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("Hunter2Hunter2xx"), "{text}");
    assert!(!text.contains("alice@example.com"), "{text}");
    assert!(text.contains("{not json"), "{text}");

    let strict: Vec<&str> = args.iter().copied().chain(["--strict"]).collect();
    let out = run(dir.path(), &strict, "");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "nothing written under --strict");
}
