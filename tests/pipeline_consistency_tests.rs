//! The per-content pipeline must behave the same for plain files, stdin and
//! archive entries: same strict handling, same seeding gate, same discovery,
//! same fallback scanner, same entropy coverage and the same labels.
//!
//! Each test drives the real binary and plants a distinctive value that must
//! (or, where noted, must not) be redacted.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::{tempdir, TempDir};

/// A value long enough to pass every seeding gate.
const CANARY: &str = "Zq9CANARYpipeline77";

/// Profile redacting `*password*` fields in YAML files.
const YAML_PROFILE: &str = r#"[{"processor":"yaml","extensions":[".yaml"],"fields":[{"pattern":"*password*","category":"custom:password"}]}]"#;

/// YAML that no parser accepts, with the canary in an unstructured line.
fn malformed_yaml() -> String {
    format!("list: [unclosed\n  other: {CANARY}\n")
}

struct Workspace {
    dir: TempDir,
}

impl Workspace {
    fn new() -> Self {
        let ws = Self {
            dir: tempdir().unwrap(),
        };
        ws.write("profile.json", YAML_PROFILE);
        ws.write("secrets.json", "[]");
        fs::create_dir_all(ws.path("out")).unwrap();
        ws
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, content).unwrap();
        p
    }

    /// Run the binary on `inputs` with the YAML profile and an empty secrets
    /// file, writing into `out/`. Write-back is disabled so runs never feed
    /// each other.
    fn run(&self, inputs: &[&str], extra: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
        for i in inputs {
            cmd.arg(self.path(i));
        }
        cmd.args(["--profile"])
            .arg(self.path("profile.json"))
            .arg("-s")
            .arg(self.path("secrets.json"))
            .arg("--no-structured-handoff")
            .arg("-o")
            .arg(self.path("out"))
            .args(extra)
            .env("SCOUR_SECRETS_LOG", "warn")
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .output()
            .unwrap()
    }

    fn output(&self, name: &str) -> String {
        fs::read_to_string(self.path("out").join(name)).unwrap()
    }

    fn out_dir_entries(&self) -> Vec<String> {
        fs::read_dir(self.path("out"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// ---------------------------------------------------------------------------
// Strict handling for plain files (characterization: today's behaviour)
// ---------------------------------------------------------------------------

#[test]
fn strict_fails_on_a_malformed_structured_file_and_writes_nothing() {
    let ws = Workspace::new();
    ws.write("bad.yaml", &malformed_yaml());
    let out = ws.run(&["bad.yaml"], &["--strict"]);
    assert!(!out.status.success(), "strict run must fail");
    assert!(
        stderr(&out).contains("bad.yaml"),
        "error names the file: {}",
        stderr(&out)
    );
    assert!(!stderr(&out).contains(CANARY), "error must not echo values");
    assert!(ws.out_dir_entries().is_empty(), "no output on failure");
}

#[test]
fn non_strict_warns_and_falls_back_to_the_scanner() {
    let ws = Workspace::new();
    ws.write(
        "bad.yaml",
        &format!("password: {CANARY}\n{}", malformed_yaml()),
    );
    // The canary is also a secrets-file literal, so the fallback scanner must
    // redact it even though the structured pass failed.
    ws.write(
        "secrets.json",
        &format!(r#"[{{"pattern":"{CANARY}","kind":"literal","category":"custom:canary"}}]"#),
    );
    let out = ws.run(&["bad.yaml"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("falling back to scanner"),
        "warning expected: {err}"
    );
    assert!(!err.contains(CANARY), "warning must not echo values");
    let sanitized = ws.output("bad-sanitized.yaml");
    assert!(!sanitized.contains(CANARY), "leaked: {sanitized}");
    assert!(sanitized.contains("list: [unclosed"), "content kept");
}

// ---------------------------------------------------------------------------
// Run-wide seeding gate
// ---------------------------------------------------------------------------

/// A discovered 4-digit value ("8080") must not become a run-wide literal:
/// it would rewrite ports and years in every other file. A long discovered
/// value still must.
#[test]
fn run_wide_seeding_skips_four_digit_values() {
    let ws = Workspace::new();
    ws.write(
        "app.yaml",
        &format!("db_password: 8080\napi_password: {CANARY}\n"),
    );
    ws.write(
        "app.log",
        &format!("listening on 8080\nlogin with {CANARY}\n"),
    );
    let out = ws.run(&["app.yaml", "app.log"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let log = ws.output("app-sanitized.log");
    assert!(log.contains("listening on 8080"), "port rewritten: {log}");
    assert!(!log.contains(CANARY), "discovered value leaked: {log}");
}

// ---------------------------------------------------------------------------
// Archive entries
// ---------------------------------------------------------------------------

#[cfg(feature = "archive")]
mod archive {
    use super::*;

    pub(super) fn tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            for (name, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_mtime(1_700_000_000);
                hdr.set_cksum();
                builder.append_data(&mut hdr, *name, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        buf
    }

    #[test]
    fn malformed_archive_entry_warns_with_entry_name_only() {
        let ws = Workspace::new();
        let tar = tar_bytes(&[("conf/bad.yaml", malformed_yaml().as_bytes())]);
        fs::write(ws.path("bundle.tar"), tar).unwrap();
        let out = ws.run(&["bundle.tar"], &[]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains("falling back to scanner") && err.contains("conf/bad.yaml"),
            "warning naming the entry expected: {err}"
        );
        assert!(!err.contains(CANARY), "warning must not echo values: {err}");
    }
}
