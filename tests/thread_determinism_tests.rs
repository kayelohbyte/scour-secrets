//! Output must not depend on `--threads`. Each structured entry seeds the
//! values its own fields produced as literals; it used to seed every value
//! the shared store gained while it ran, which with parallel entries
//! included values other entries were adding at the same moment.
#![cfg(feature = "archive")]

use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn build(dir: &Path) {
    let mut b = tar::Builder::new(fs::File::create(dir.join("in.tar")).unwrap());
    let mut add = |name: &str, body: String| {
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, body.as_bytes()).unwrap();
    };
    for i in 0..300 {
        // Pattern match with context: `pw=` marks the value.
        add(
            &format!("cfg/{i:03}.txt"),
            format!("pw=Word{i}x\n").repeat(50),
        );
        // Structured entry mentioning the same word without context.
        let words: Vec<String> = (0..300).map(|j| format!("Word{j}x")).collect();
        add(
            &format!("logs/{i:03}.log"),
            format!(
                "{{\"user\":\"u{i}\",\"msg\":\"saw {}\"}}\n",
                words.join(" ")
            ),
        );
    }
    b.finish().unwrap();
}

fn run(dir: &Path, threads: &str) -> Vec<u8> {
    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .current_dir(dir)
        .args([
            "in.tar",
            "-o",
            "out.tar",
            "-s",
            "secrets.json",
            "--profile",
            "profile.json",
            "--no-write-back",
            "-d",
            "--threads",
            threads,
        ])
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_NO_CONFIG", "1")
        .env("SCOUR_SECRETS_PASSWORD", "test-password")
        .env("SCOUR_SECRETS_LOG", "error")
        .env("HOME", dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read(dir.join("out.tar")).unwrap()
}

#[test]
fn archive_output_does_not_depend_on_thread_count() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("secrets.json"),
        r#"[{"pattern":"pw=([A-Za-z]+[0-9]+x)","kind":"regex","category":"custom:password","label":"pw"}]"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("profile.json"),
        r#"[{"processor":"log","extensions":[".log"],"fields":[{"pattern":"user","category":"name"}]}]"#,
    )
    .unwrap();
    build(dir.path());
    let one = run(dir.path(), "1");
    for _ in 0..3 {
        let many = run(dir.path(), "8");
        assert!(one == many, "--threads 8 output differs from --threads 1");
    }
}
