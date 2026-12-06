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
            .arg("--no-write-back")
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

/// The same gate for a processor without span edits (env): the four-digit
/// value is not seeded run-wide, so the log keeps its port, but the `.env`
/// file's own field is still redacted.
#[test]
fn run_wide_seeding_skips_four_digit_values_env() {
    let ws = Workspace::new();
    ws.write(
        "profile.json",
        r#"[{"processor":"env","extensions":[".env"],"fields":[{"pattern":"*PASSWORD*","category":"custom:password"}]}]"#,
    );
    ws.write(
        "app.env",
        &format!("DB_PASSWORD=8080\nAPI_PASSWORD={CANARY}\n"),
    );
    ws.write(
        "app.log",
        &format!("listening on 8080\nlogin with {CANARY}\n"),
    );
    let out = ws.run(&["app.env", "app.log"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let env = ws.output("app-sanitized.env");
    assert!(!env.contains("DB_PASSWORD=8080"), "own field leaked: {env}");
    assert!(!env.contains(CANARY), "own field leaked: {env}");
    let log = ws.output("app-sanitized.log");
    assert!(log.contains("listening on 8080"), "port rewritten: {log}");
    assert!(!log.contains(CANARY), "discovered value leaked: {log}");
}

// ---------------------------------------------------------------------------
// Structured fallback
// ---------------------------------------------------------------------------

/// A value discovered in one structured file must be redacted in another
/// profile-matched file that fails to parse and falls back to the scanner.
#[test]
fn fallback_for_malformed_file_uses_discovered_values() {
    let ws = Workspace::new();
    ws.write("good.yaml", &format!("password: {CANARY}\n"));
    ws.write("bad.yaml", &malformed_yaml());
    let out = ws.run(&["good.yaml", "bad.yaml"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    for name in ["good-sanitized.yaml", "bad-sanitized.yaml"] {
        let text = ws.output(name);
        assert!(!text.contains(CANARY), "{name} leaked: {text}");
    }
}

/// The same for a profile-matched file over `--max-structured-size`, which
/// skips the structured pass without a streaming processor.
#[test]
fn oversized_structured_file_uses_discovered_values() {
    let ws = Workspace::new();
    ws.write("good.yaml", &format!("password: {CANARY}\n"));
    let big = format!("# {}\nnote: {CANARY}\n", "x".repeat(200));
    ws.write("big.yaml", &big);
    let out = ws.run(
        &["good.yaml", "big.yaml"],
        &["--max-structured-size", "100"],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = ws.output("big-sanitized.yaml");
    assert!(!text.contains(CANARY), "leaked: {text}");
}

// ---------------------------------------------------------------------------
// Entropy coverage
// ---------------------------------------------------------------------------

const JSONL_PROFILE: &str = r#"[{"processor":"jsonl","extensions":[".jsonl"],"fields":[{"pattern":"password","category":"custom:password"}]}]"#;

/// A structured file over `--max-structured-size` goes through the streaming
/// processor, which cannot run entropy detection. That must be reported.
#[test]
fn streaming_structured_file_reports_skipped_entropy() {
    let ws = Workspace::new();
    ws.write("profile.json", JSONL_PROFILE);
    let line = "{\"password\":\"hunter2-value\",\"note\":\"plain\"}\n";
    ws.write("events.jsonl", &line.repeat(10));
    let args = ["--max-structured-size", "16", "--entropy-threshold", "4.5"];

    let out = ws.run(&["events.jsonl"], &args);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("entropy detection skipped") && err.contains("events.jsonl"),
        "warning expected: {err}"
    );

    let ws = Workspace::new();
    ws.write("profile.json", JSONL_PROFILE);
    ws.write("events.jsonl", &line.repeat(10));
    let mut strict_args = args.to_vec();
    strict_args.push("--strict");
    let out = ws.run(&["events.jsonl"], &strict_args);
    assert!(!out.status.success(), "strict run must fail");
    assert!(
        stderr(&out).contains("entropy detection cannot run on"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(ws.out_dir_entries().is_empty(), "no output on failure");
}

/// A plain file too large to buffer for stdout output streams without
/// entropy detection, which must be reported. Writes a 257 MiB file and
/// takes ~15 s in a debug build, so it is opt-in:
/// `cargo test --test pipeline_consistency_tests -- --ignored`.
#[test]
#[ignore = "writes a 257 MiB file"]
fn oversized_stdout_file_reports_skipped_entropy() {
    use std::io::Write as _;
    let ws = Workspace::new();
    let path = ws.path("big.log");
    let mut f = std::io::BufWriter::new(fs::File::create(&path).unwrap());
    let line = b"2026-12-05 INFO request ok path=/api/v1/items status=200\n";
    let mut written = 0u64;
    while written <= 257 * 1024 * 1024 {
        f.write_all(line).unwrap();
        written += line.len() as u64;
    }
    drop(f);
    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .arg(&path)
        .args(["-o", "-", "--entropy-threshold", "4.5", "--strict"])
        .env("SCOUR_SECRETS_LOG", "warn")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .stdout(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success(), "strict run must fail");
    assert!(
        stderr(&out).contains("entropy detection cannot run on"),
        "stderr: {}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// Labels and counts
// ---------------------------------------------------------------------------

/// YAML with a profile field and the same value repeated in a comment.
fn labelled_yaml() -> String {
    format!("# rotated {CANARY} last week\npassword: {CANARY}\nhost: db\n")
}

/// `(matches, pattern_counts)` for the only file in a JSON report.
fn report_counts(path: &std::path::Path) -> (u64, serde_json::Value) {
    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let files = report["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1, "one file expected: {report}");
    (
        files[0]["matches"].as_u64().unwrap(),
        files[0]["pattern_counts"].clone(),
    )
}

/// The same structured content is counted and labelled the same way
/// whether it arrives as a file or on stdin: in-place field edits under
/// `profile-field`, the repeated value under `profile-discovered:`.
#[test]
fn stdin_and_file_reports_count_and_label_alike() {
    use std::io::Write as _;
    let ws = Workspace::new();
    ws.write("app.yaml", &labelled_yaml());
    let file_report = ws.path("file-report.json");
    let out = ws.run(&["app.yaml"], &["--report", file_report.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let stdin_report = ws.path("stdin-report.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .arg("-")
        .arg("--format")
        .arg("yaml")
        .arg("--profile")
        .arg(ws.path("profile.json"))
        .arg("-s")
        .arg(ws.path("secrets.json"))
        .arg("--no-write-back")
        .arg("--report")
        .arg(&stdin_report)
        .env("SCOUR_SECRETS_LOG", "warn")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(labelled_yaml().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(CANARY));

    let (file_matches, file_counts) = report_counts(&file_report);
    let (stdin_matches, stdin_counts) = report_counts(&stdin_report);
    assert_eq!(file_counts, stdin_counts, "pattern counts differ");
    assert_eq!(file_matches, stdin_matches, "match totals differ");
    assert_eq!(file_counts["profile-field"], 1, "{file_counts}");
    assert_eq!(
        file_counts["profile-discovered:custom:password"], 1,
        "{file_counts}"
    );
}

// ---------------------------------------------------------------------------
// Archive entries
// ---------------------------------------------------------------------------

#[cfg(feature = "archive")]
mod archive {
    use super::*;
    use std::io::{Cursor, Read, Write};
    use std::path::Path;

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

    pub(super) fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    /// Every entry of a tar file as `(name, text)`.
    pub(super) fn tar_entries(path: &Path) -> Vec<(String, String)> {
        let mut ar = tar::Archive::new(fs::File::open(path).unwrap());
        ar.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = e.path().unwrap().to_string_lossy().into_owned();
                let mut s = String::new();
                e.read_to_string(&mut s).unwrap();
                (name, s)
            })
            .collect()
    }

    /// Every entry of a zip file as `(name, text)`.
    pub(super) fn zip_entries(path: &Path) -> Vec<(String, String)> {
        let mut ar = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
        (0..ar.len())
            .map(|i| {
                let mut e = ar.by_index(i).unwrap();
                let mut s = String::new();
                e.read_to_string(&mut s).unwrap();
                (e.name().unwrap().to_string(), s)
            })
            .collect()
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

    fn write_archive(ws: &Workspace, zip: bool) -> &'static str {
        let bad = malformed_yaml();
        let entries: [(&str, &[u8]); 2] = [
            ("conf/bad.yaml", bad.as_bytes()),
            ("conf/good.yaml", b"password: fine-value-1\n"),
        ];
        if zip {
            fs::write(ws.path("bundle.zip"), zip_bytes(&entries)).unwrap();
            "bundle.zip"
        } else {
            fs::write(ws.path("bundle.tar"), tar_bytes(&entries)).unwrap();
            "bundle.tar"
        }
    }

    fn strict_fails_on_malformed_entry(zip: bool) {
        let ws = Workspace::new();
        let name = write_archive(&ws, zip);
        let out = ws.run(&[name], &["--strict"]);
        assert!(!out.status.success(), "strict archive run must fail");
        let err = stderr(&out);
        assert!(
            err.contains("conf/bad.yaml"),
            "error names the entry: {err}"
        );
        assert!(!err.contains(CANARY), "error must not echo values: {err}");
        assert!(
            ws.out_dir_entries().is_empty(),
            "no output on failure: {:?}",
            ws.out_dir_entries()
        );
    }

    fn non_strict_sanitizes_malformed_entry(zip: bool) {
        let ws = Workspace::new();
        ws.write(
            "secrets.json",
            &format!(r#"[{{"pattern":"{CANARY}","kind":"literal","category":"custom:canary"}}]"#),
        );
        let name = write_archive(&ws, zip);
        let out = ws.run(&[name], &[]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let outputs = ws.out_dir_entries();
        assert_eq!(outputs.len(), 1, "one output archive: {outputs:?}");
        let path = ws.path("out").join(&outputs[0]);
        let entries = if zip {
            zip_entries(&path)
        } else {
            tar_entries(&path)
        };
        assert_eq!(entries.len(), 2);
        for (entry, text) in &entries {
            assert!(!text.contains(CANARY), "{entry} leaked: {text}");
            assert!(!text.contains("fine-value-1"), "{entry} leaked: {text}");
        }
    }

    #[test]
    fn strict_fails_on_malformed_tar_entry() {
        strict_fails_on_malformed_entry(false);
    }

    #[test]
    fn strict_fails_on_malformed_zip_entry() {
        strict_fails_on_malformed_entry(true);
    }

    #[test]
    fn non_strict_sanitizes_malformed_tar_entry() {
        non_strict_sanitizes_malformed_entry(false);
    }

    #[test]
    fn non_strict_sanitizes_malformed_zip_entry() {
        non_strict_sanitizes_malformed_entry(true);
    }

    /// `--max-structured-size` applies inside archives: an entry over the
    /// limit is not parsed, so a malformed one cannot fail a strict run.
    #[test]
    fn max_structured_size_applies_to_archive_entries() {
        let ws = Workspace::new();
        let name = write_archive(&ws, false);
        let out = ws.run(&[name], &["--strict", "--max-structured-size", "8"]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// Run on `bundle` plus a sibling log holding the canary, and assert the
    /// canary (discovered only inside the archive) is gone from the log.
    fn assert_sibling_log_redacted(ws: &Workspace, bundle: &str) {
        ws.write("app.log", &format!("login with {CANARY}\n"));
        let out = ws.run(&[bundle, "app.log"], &[]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let log = ws.output("app-sanitized.log");
        assert!(
            !log.contains(CANARY),
            "archive-discovered value leaked: {log}"
        );
    }

    fn password_yaml() -> String {
        format!("password: {CANARY}\n")
    }

    #[test]
    fn value_in_gz_entry_is_redacted_in_sibling_log() {
        let ws = Workspace::new();
        let gz = gzip(password_yaml().as_bytes());
        fs::write(
            ws.path("bundle.tar"),
            tar_bytes(&[("conf/app.yaml.gz", &gz)]),
        )
        .unwrap();
        assert_sibling_log_redacted(&ws, "bundle.tar");
    }

    #[test]
    fn value_in_nested_archive_entry_is_redacted_in_sibling_log() {
        let ws = Workspace::new();
        let inner = zip_bytes(&[("app.yaml", password_yaml().as_bytes())]);
        fs::write(ws.path("bundle.tar"), tar_bytes(&[("inner.zip", &inner)])).unwrap();
        assert_sibling_log_redacted(&ws, "bundle.tar");
    }

    /// Multi-document YAML only goes through the edit pass; discovery used
    /// to run only the literal pass, so its values were never discovered.
    #[test]
    fn value_in_multi_document_yaml_entry_is_redacted_in_sibling_log() {
        let ws = Workspace::new();
        let yaml = format!("a: 1\n---\npassword: {CANARY}\n");
        fs::write(
            ws.path("bundle.zip"),
            zip_bytes(&[("app.yaml", yaml.as_bytes())]),
        )
        .unwrap();
        assert_sibling_log_redacted(&ws, "bundle.zip");
    }

    /// An archive entry is counted and labelled like the same file.
    #[test]
    fn archive_entry_report_counts_like_a_file() {
        let ws = Workspace::new();
        fs::write(
            ws.path("bundle.tar"),
            tar_bytes(&[("app.yaml", labelled_yaml().as_bytes())]),
        )
        .unwrap();
        let report = ws.path("report.json");
        let out = ws.run(&["bundle.tar"], &["--report", report.to_str().unwrap()]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let (matches, counts) = report_counts(&report);
        assert_eq!(counts["profile-field"], 1, "{counts}");
        assert_eq!(counts["profile-discovered:custom:password"], 1, "{counts}");
        assert_eq!(matches, 2, "{counts}");
    }
}
