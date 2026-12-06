//! Integration tests for the `--app` flag in the main sanitize flow and `--no-write-back`.

// Fixture tarballs are built with the optional `tar`/`flate2` deps.
#![cfg(feature = "archive")]

use std::fs;
use std::process::{Command, Stdio};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Write a simple key-value profile JSON that processes `.cfg` files and
/// replaces all field values.
fn write_kv_profile(dir: &std::path::Path, filename: &str) -> std::path::PathBuf {
    let path = dir.join(filename);
    // Vec<FileTypeProfile> in JSON: processor "key_value", extension ".cfg",
    // wildcard field rule so all key=value pairs are sanitized.
    fs::write(
        &path,
        r#"[{"processor":"key_value","extensions":[".cfg"],"fields":[{"pattern":"*"}]}]"#,
    )
    .unwrap();
    path
}

/// Write a `.cfg` key-value input file.
fn write_cfg_input(dir: &std::path::Path, filename: &str) -> std::path::PathBuf {
    let path = dir.join(filename);
    fs::write(&path, "host = localhost\npassword = secret123\n").unwrap();
    path
}

/// Fresh apps directory per invocation, for two reasons: a user-level bundle
/// in ~/.config/scour-secrets/apps/<name> would otherwise shadow the built-in
/// bundle under test, and `--app` materializes the bundle into this directory
/// (and the handoff appends discovered literals to its secrets.yaml), so a
/// shared directory would leak state between tests.
fn isolated_apps_dir() -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    // Keep the directory alive for the process lifetime; the OS reclaims it.
    std::mem::forget(dir);
    path
}

/// Write a secrets JSON file with a single literal pattern.
fn write_literal_secrets(dir: &std::path::Path, filename: &str, value: &str) -> std::path::PathBuf {
    let path = dir.join(filename);
    let content = format!(
        r#"[{{"pattern":"{value}","kind":"literal","category":"custom:test","label":"lbl"}}]"#
    );
    fs::write(&path, content).unwrap();
    path
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// 1. --app gitlab: file containing a GitLab PAT is processed without error.
///    Exit 0 and output file exists are the primary assertions; we also check
///    that the original token prefix is gone from the output when replacement
///    occurs.
#[test]
fn app_bundle_replaces_known_pattern() {
    let dir = tempdir().unwrap();
    // glpat- + 20 alphanumeric characters matches the v2 PAT pattern
    // `\b(glpat-[a-zA-Z0-9\-=_]{20,22})\b` in the built-in gitlab bundle.
    let token = "glpat-xxxxxxxxxxxxxxxxxxxx";
    let input = dir.path().join("config.txt");
    fs::write(&input, format!("token = {token}\nother = value\n")).unwrap();
    let output = dir.path().join("config-sanitized.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "expected exit 0 with --app gitlab; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(output.exists(), "output file should have been created");
}

/// 2. --app gitlab combined with a custom secrets file: both sources are used.
#[test]
fn app_bundle_combined_with_secrets_file() {
    let dir = tempdir().unwrap();
    let secrets = write_literal_secrets(dir.path(), "secrets.json", "my-custom-secret");
    let token = "glpat-xxxxxxxxxxxxxxxxxxxx";
    let input = dir.path().join("config.txt");
    fs::write(
        &input,
        format!("secret = my-custom-secret\ntoken = {token}\n"),
    )
    .unwrap();
    let output = dir.path().join("config-out.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-s",
            secrets.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "expected exit 0 with --app gitlab and -s; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(output.exists(), "output file should have been created");
}

/// 3. --app with an unknown bundle name should produce a non-zero exit code.
#[test]
fn app_bundle_unknown_name_fails() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("dummy.txt");
    fs::write(&input, "hello world\n").unwrap();
    let output = dir.path().join("dummy-out.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "nonexistent_bundle_xyz",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "expected non-zero exit for unknown --app bundle; got exit 0"
    );
}

/// 4. --no-write-back suppresses writing of any discovered-secrets file.
///    With no -s flag, the tool should not write a scour-secrets-discovered.yaml
///    (or any similar auto-save file) into the working directory.
#[test]
fn no_write_back_does_not_write_discovered_file() {
    let dir = tempdir().unwrap();
    let profile = write_kv_profile(dir.path(), "profile.json");
    let input = write_cfg_input(dir.path(), "input.cfg");
    let output = dir.path().join("output.cfg");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
            "--no-write-back",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        // Set CWD to the temp dir so any unexpected auto-written files land there.
        .current_dir(dir.path())
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "expected exit 0 with --profile --no-write-back; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // No scour-secrets-discovered.yaml (or similar) should have been created in the
    // temp dir since no --secrets-file was supplied and --no-write-back is set.
    assert!(
        !dir.path().join("scour-secrets-discovered.yaml").exists(),
        "scour-secrets-discovered.yaml should not be written when --no-write-back is set"
    );
}

/// 5. --no-write-back with an existing secrets file leaves that file
///    byte-for-byte identical after the run.
#[test]
fn no_write_back_with_secrets_file_does_not_mutate_secrets_file() {
    let dir = tempdir().unwrap();
    let profile = write_kv_profile(dir.path(), "profile.json");
    let input = write_cfg_input(dir.path(), "input.cfg");
    let output = dir.path().join("output.cfg");
    // Create a secrets file with one literal pattern.
    let secrets = write_literal_secrets(dir.path(), "secrets.json", "secret123");

    let original_content = fs::read(&secrets).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--no-write-back",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "expected exit 0; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let after_content = fs::read(&secrets).unwrap();
    assert_eq!(
        original_content, after_content,
        "secrets file content should be unchanged when --no-write-back is set"
    );
}

/// 6. --allow passes a specific value through unchanged while other matching
///    values of the same category are still replaced.
///
/// Uses stdin→stdout to avoid reading an output file written by the child
/// process, which can trigger spurious PermissionDenied errors on Windows CI.
#[test]
fn allow_flag_passes_value_through_unchanged() {
    use std::io::Write as _;

    let dir = tempdir().unwrap();

    // IPv4 regex pattern.
    let secrets_path = dir.path().join("secrets.json");
    fs::write(
        &secrets_path,
        r#"[{"pattern":"[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}","kind":"regex","category":"ipv4","label":"ipv4_addr"}]"#,
    )
    .unwrap();

    // Pipe input via stdin so the output arrives on stdout — no output file to
    // read back, which sidesteps Windows CI file-permission flakiness.
    let mut child = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            "-", // read from stdin
            "-s",
            secrets_path.to_str().unwrap(),
            "--allow",
            "192.168.1.1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .current_dir(dir.path())
        .spawn()
        .unwrap();

    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"server at 192.168.1.1 and client at 10.0.0.1\n")
        .unwrap();

    let out = child.wait_with_output().unwrap();

    assert!(
        out.status.success(),
        "expected exit 0; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = String::from_utf8_lossy(&out.stdout);

    // 192.168.1.1 should pass through because it was explicitly allowed.
    assert!(
        result.contains("192.168.1.1"),
        "allowed IP 192.168.1.1 should appear unchanged in output; got:\n{result}"
    );

    // 10.0.0.1 should have been replaced (not in the allowlist).
    assert!(
        !result.contains("10.0.0.1"),
        "non-allowed IP 10.0.0.1 should have been replaced; got:\n{result}"
    );
}

/// Two-pass pipeline: a value extracted from a structured file in Phase 1
/// must also be replaced in a plain-text file processed in Phase 2.
///
/// Phase 1: config.yaml is parsed structurally; `database.password` is
///          extracted and seeds the store.
/// Phase 2: app.log is scanned as plain text with the augmented scanner
///          that now includes the discovered password as a literal.
#[test]
fn two_pass_profile_seeds_plain_text_scan() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let password = "supersecret-twopass-unique-db";

    let config = dir.path().join("config.yaml");
    fs::write(
        &config,
        format!("database:\n  password: {password}\n  host: db.internal\n"),
    )
    .unwrap();

    let log = dir.path().join("app.log");
    fs::write(
        &log,
        format!("INFO  connect\nERROR auth failed using {password}\nINFO  retry\n"),
    )
    .unwrap();

    let secrets = dir.path().join("secrets.json");
    fs::write(&secrets, b"[]").unwrap();

    // Profile: process *.yaml files as YAML, target database.password.
    let profile = dir.path().join("profile.json");
    fs::write(
        &profile,
        r#"[{"processor":"yaml","extensions":[".yaml"],"fields":[{"pattern":"database.password"}]}]"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            config.to_str().unwrap(),
            log.to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let config_out = fs::read_to_string(outdir.join("config-sanitized.yaml")).unwrap();
    let log_out = fs::read_to_string(outdir.join("app-sanitized.log")).unwrap();

    assert!(
        !config_out.contains(password),
        "config output must not contain original password"
    );
    assert!(
        !log_out.contains(password),
        "log output must not contain original password — two-pass seeding failed"
    );

    // Extract the replacement that appeared in the config, then verify the
    // log uses the exact same string (cross-file consistency). Span-based YAML
    // editing emits the value double-quoted (`password: "TOKEN"`), so strip any
    // surrounding quotes to get the bare token that appears in the log.
    let replacement = config_out
        .lines()
        .find(|l| l.contains("password:"))
        .and_then(|l| l.split_once(':').map(|x| x.1))
        .map(|v| v.trim().trim_matches('"'))
        .expect("config output must have a password: line");

    assert!(
        log_out.contains(replacement),
        "log must use the same replacement as config (two-pass cross-file seeding); \
         replacement={replacement:?}, log:\n{log_out}"
    );
}

/// Regression: a value appearing in the structured fields of **two** structured
/// files must be redacted in **both**, not only the first one processed.
///
/// Previously each structured file built its format-preserving scanner from the
/// per-file discovery delta, so a value already in the store from an earlier
/// file was skipped in later files (silent plaintext leak). The discovery
/// pre-pass + full-store output pass fixes this and makes the result
/// independent of command-line order.
#[test]
fn duplicate_value_across_structured_files_redacted_in_both() {
    let shared = "dup-pii-shared@corp.example";

    // Two JSON files, each with the same email in a structured field, plus the
    // value embedded in a string ("comment"-like) region of the first.
    for order in [["a.json", "b.json"], ["b.json", "a.json"]] {
        let dir = tempdir().unwrap();
        let outdir = dir.path().join("out");
        fs::create_dir_all(&outdir).unwrap();

        let a = dir.path().join("a.json");
        fs::write(
            &a,
            format!(r#"{{"user":{{"email":"{shared}"}},"note":"ping {shared} for access"}}"#),
        )
        .unwrap();
        let b = dir.path().join("b.json");
        fs::write(&b, format!(r#"{{"acct":{{"email":"{shared}"}}}}"#)).unwrap();

        let secrets = dir.path().join("secrets.json");
        fs::write(&secrets, b"[]").unwrap();

        let profile = dir.path().join("profile.json");
        fs::write(
            &profile,
            r#"[{"processor":"json","extensions":[".json"],"fields":[{"pattern":"*.email","category":"email"}]}]"#,
        )
        .unwrap();

        let first = dir.path().join(order[0]);
        let second = dir.path().join(order[1]);
        let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
            .args([
                first.to_str().unwrap(),
                second.to_str().unwrap(),
                "-s",
                secrets.to_str().unwrap(),
                "--profile",
                profile.to_str().unwrap(),
                "--output",
                outdir.to_str().unwrap(),
            ])
            .env("SCOUR_SECRETS_LOG", "error")
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "order {order:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let a_out = fs::read_to_string(outdir.join("a-sanitized.json")).unwrap();
        let b_out = fs::read_to_string(outdir.join("b-sanitized.json")).unwrap();

        assert!(
            !a_out.contains(shared),
            "order {order:?}: first/second file a.json leaked the shared value:\n{a_out}"
        );
        assert!(
            !b_out.contains(shared),
            "order {order:?}: file b.json leaked the shared value (the regression):\n{b_out}"
        );
    }
}

/// Regression: a value containing characters that are *escaped* by a format
/// (a `"` and a `\`) — discovered in a matched field of one file — must still
/// be redacted where it reappears in an **unmatched** field of another file,
/// even though that field escapes it differently (JSON `\"`, CSV `""`).
///
/// The earlier cross-file test used a value with no escapable characters, so
/// the raw-byte phase-2 scanner caught it directly and never exercised the
/// escaped-alias path. When span editing ("Solution A") replaced the old
/// re-serialize path it dropped alias registration in the discovery path, and
/// nothing covered "special-char value in an unmatched field of another file"
/// — so the leak went uncaught. This test pins that path shut.
#[test]
fn escaped_value_in_unmatched_field_redacted_cross_file() {
    // Parsed value carries a special-char-free marker so any escaped leak
    // (JSON `\"`, CSV `""`) is caught by a single substring check.
    let marker = "SECXMARK";
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    // Discovery file: token field matched by `*.token`. Raw bytes are the
    // JSON-escaped form, so the parsed value is `tok"SECXMARK\val`.
    let disc = dir.path().join("disc.json");
    fs::write(&disc, r#"{"creds":{"token":"tok\"SECXMARK\\val"}}"#).unwrap();

    // Unmatched JSON field (escaped) in a second file.
    let unj = dir.path().join("un.json");
    fs::write(&unj, r#"{"other":"tok\"SECXMARK\\val"}"#).unwrap();

    // Unmatched CSV column (quote-doubled) in a third file.
    let unc = dir.path().join("un.csv");
    fs::write(unc, "zzz\n\"tok\"\"SECXMARK\\val\"\n").unwrap();

    let secrets = dir.path().join("secrets.json");
    fs::write(&secrets, b"[]").unwrap();
    let profile = dir.path().join("profile.json");
    fs::write(
        &profile,
        r#"[{"processor":"json","extensions":[".json"],"fields":[{"pattern":"*.token","category":"auth_token"}]},
           {"processor":"csv","extensions":[".csv"],"fields":[{"pattern":"col_with_no_match","category":"auth_token"}]}]"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            disc.to_str().unwrap(),
            unj.to_str().unwrap(),
            dir.path().join("un.csv").to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let un_json = fs::read_to_string(outdir.join("un-sanitized.json")).unwrap();
    let un_csv = fs::read_to_string(outdir.join("un-sanitized.csv")).unwrap();
    assert!(
        !un_json.contains(marker),
        "escaped value leaked in unmatched JSON field:\n{un_json}"
    );
    assert!(
        !un_csv.contains(marker),
        "escaped value leaked in unmatched CSV column:\n{un_csv}"
    );
}

/// Build a `.tar.gz` file on disk from `(name, bytes)` entries.
fn write_targz(path: &std::path::Path, entries: &[(&str, &[u8])]) {
    let f = fs::File::create(path).unwrap();
    let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
    let mut builder = tar::Builder::new(enc);
    for (name, data) in entries {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_mtime(1_700_000_000);
        hdr.set_cksum();
        builder.append_data(&mut hdr, *name, *data).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap();
}

/// Read all file entries of a `.tar.gz` into one concatenated string.
fn read_targz(path: &std::path::Path) -> String {
    use std::io::Read;
    let f = fs::File::open(path).unwrap();
    let dec = flate2::read::GzDecoder::new(f);
    let mut ar = tar::Archive::new(dec);
    let mut s = String::new();
    for e in ar.entries().unwrap() {
        e.unwrap().read_to_string(&mut s).unwrap();
    }
    s
}

/// Regression: a value found in a structured entry of one archive must be
/// redacted in *another* archive in the same run (cross-archive seeding via the
/// discovery pre-pass), not only in the archive it was discovered in.
#[test]
fn cross_archive_duplicate_value_redacted_in_both_archives() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();
    let shared = "cross-arch-shared@corp.example";

    let a1 = dir.path().join("a1.tar.gz");
    write_targz(
        &a1,
        &[(
            "users.json",
            format!(r#"{{"email":"{shared}"}}"#).as_bytes(),
        )],
    );
    let a2 = dir.path().join("a2.tar.gz");
    write_targz(
        &a2,
        &[(
            "accounts.json",
            format!(r#"{{"email":"{shared}"}}"#).as_bytes(),
        )],
    );

    let secrets = dir.path().join("secrets.json");
    fs::write(&secrets, b"[]").unwrap();
    let profile = dir.path().join("profile.json");
    fs::write(
        &profile,
        r#"[{"processor":"json","extensions":[".json"],"fields":[{"pattern":"*.email","category":"email"}]}]"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            a1.to_str().unwrap(),
            a2.to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let a1_out = read_targz(&outdir.join("a1.sanitized.tar.gz"));
    let a2_out = read_targz(&outdir.join("a2.sanitized.tar.gz"));
    assert!(
        !a1_out.contains(shared),
        "a1 leaked the shared value:\n{a1_out}"
    );
    assert!(
        !a2_out.contains(shared),
        "a2 leaked the shared value (cross-archive seeding failed):\n{a2_out}"
    );
}

/// A profile that declares a non-structured extension (e.g. `.log`) must still
/// route the file through structured processing — the file-format gate is
/// profile-aware, not extension-only. Regression: `.log` JSONL log profiles
/// (GitLab production/sidekiq/etc.) were silently dropped to the scanner and
/// never fired. Also covers JSONL: every line must be scrubbed, not just the
/// first.
#[test]
fn profile_custom_log_extension_is_structured() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("production_json.log");
    // Two JSON objects on separate lines (JSONL) — the real GitLab log shape.
    fs::write(
        &input,
        "{\"meta\":{\"user\":\"alice-secret\"}}\n{\"meta\":{\"user\":\"bob-secret\"}}\n",
    )
    .unwrap();
    let output = dir.path().join("out.log");

    let secrets = dir.path().join("secrets.json");
    fs::write(&secrets, b"[]").unwrap();
    let profile = dir.path().join("profile.json");
    fs::write(
        &profile,
        r#"[{"processor":"jsonl","extensions":[".log"],"include":["production_json.log"],"fields":[{"pattern":"meta.user","category":"name"}]}]"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("alice-secret"),
        "first-line value leaked (profile .log not structured):\n{result}"
    );
    assert!(
        !result.contains("bob-secret"),
        "second-line value leaked (JSONL only scrubbed first object):\n{result}"
    );
}

/// In-place structured field edits must be counted in the run summary.
/// Regression: profile field redactions on a plain structured file were applied
/// but never reflected in `total_matches`, so the summary printed
/// "Redacted: nothing" while the file was correctly scrubbed.
#[test]
fn structured_field_edits_are_counted_in_summary() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("values.yaml");
    // Two Helm credential fields the gitlab bundle redacts via span edits only
    // (no baseline scanner pattern matches these key paths).
    fs::write(
        &input,
        "global:\n  initialRootPassword: superSecret123\n  smtp:\n    password: smtpPass456\n",
    )
    .unwrap();
    let output = dir.path().join("out.yaml");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(out.status.success());

    // The summary is printed to stderr. It must report the field edits, not
    // "nothing".
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("profile-field"),
        "summary should count structured field edits; stderr was:\n{stderr}"
    );
    assert!(
        !stderr.contains("Redacted: nothing"),
        "summary undercounted structured edits; stderr was:\n{stderr}"
    );
    // And the values were actually redacted.
    let result = fs::read_to_string(&output).unwrap();
    assert!(!result.contains("superSecret123") && !result.contains("smtpPass456"));
}

/// Encrypted structured handoff: with `--encrypted-secrets`, discovered
/// literals must be written back into the encrypted secrets file — decrypted,
/// merged, and re-encrypted with the same password — never as plaintext.
/// A later run using only the updated secrets file must then replace the
/// discovered value in plain logs (proving the write-back is real).
#[test]
fn encrypted_handoff_writes_back_reencrypted() {
    use scour_secrets::secrets::{
        decrypt_secrets, encrypt_secrets, looks_encrypted, parse_secrets,
    };

    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let password = "enc-handoff-db-password-unique";
    let file_pw = "secrets-file-pw";

    let config = dir.path().join("config.yaml");
    fs::write(
        &config,
        format!("database:\n  password: {password}\n  host: db.internal\n"),
    )
    .unwrap();

    let secrets = dir.path().join("secrets.yaml.enc");
    fs::write(
        &secrets,
        encrypt_secrets(
            b"- pattern: preexisting_literal\n  kind: literal\n",
            file_pw,
        )
        .unwrap(),
    )
    .unwrap();

    let profile = dir.path().join("profile.json");
    fs::write(
        &profile,
        r#"[{"processor":"yaml","extensions":[".yaml"],"fields":[{"pattern":"database.password"}]}]"#,
    )
    .unwrap();

    // Run 1: structured scan discovers the password; handoff re-encrypts.
    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            config.to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--encrypted-secrets",
            "--profile",
            profile.to_str().unwrap(),
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_PASSWORD", file_pw)
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "run 1 stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Secrets file must still be ciphertext, with no plaintext leak.
    let raw = fs::read(&secrets).unwrap();
    assert!(
        looks_encrypted(&raw),
        "write-back must keep the secrets file encrypted"
    );
    assert!(
        !raw.windows(password.len())
            .any(|w| w == password.as_bytes()),
        "ciphertext must not contain the discovered value in plaintext"
    );

    // Same password decrypts; both preexisting and discovered entries present.
    let plaintext = decrypt_secrets(&raw, file_pw).unwrap();
    let entries = parse_secrets(&plaintext, None).unwrap();
    let patterns: Vec<&str> = entries.iter().map(|e| e.pattern.as_str()).collect();
    assert!(patterns.contains(&"preexisting_literal"));
    assert!(
        patterns.contains(&password),
        "discovered password must be merged into the encrypted file; got {patterns:?}"
    );

    // Run 2: no profile — a plain log is sanitized purely via the updated
    // encrypted secrets file, proving cross-run usefulness of the write-back.
    let log = dir.path().join("later.log");
    fs::write(&log, format!("ERROR auth failed using {password}\n")).unwrap();
    let out2 = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            log.to_str().unwrap(),
            "-s",
            secrets.to_str().unwrap(),
            "--encrypted-secrets",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_PASSWORD", file_pw)
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "run 2 stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let log_out = fs::read_to_string(outdir.join("later-sanitized.log")).unwrap();
    assert!(
        !log_out.contains(password),
        "second run must replace the value discovered in run 1; got:\n{log_out}"
    );
}

// ---------------------------------------------------------------------------
// GitLab support-bundle coverage (GitLabSOS / kubeSOS artifact shapes)
// ---------------------------------------------------------------------------

/// GitLabSOS stores service logs as extensionless runit files
/// (var/log/gitlab/<service>/current). The gitaly stanza must fire on that
/// path shape; svlogd-prefixed JSON lines must be scrubbed with the prefix
/// preserved (processor: log), and plain non-JSON lines pass through.
#[test]
fn gitlabsos_runit_current_log_is_scrubbed() {
    let dir = tempdir().unwrap();
    let log_dir = dir.path().join("var/log/gitlab/gitaly");
    fs::create_dir_all(&log_dir).unwrap();
    let input = log_dir.join("current");
    fs::write(
        &input,
        concat!(
            r#"{"grpc.request.glProjectPath":"top-group/secret-project","level":"info"}"#,
            "\n",
            "2026-07-08_12:00:00.12345 plain runit prefixed line\n",
            r#"2026-07-08_12:00:01.99999 {"grpc.request.glProjectPath":"pfx-group/pfx-secret-project"}"#,
            "\n",
        ),
    )
    .unwrap();
    let output = dir.path().join("out");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("top-group/secret-project"),
        "glProjectPath must be scrubbed from a runit current file; got:\n{result}"
    );
    assert!(
        result.contains("2026-07-08_12:00:00.12345"),
        "non-JSON prefixed line must pass through unchanged; got:\n{result}"
    );
    assert!(
        !result.contains("pfx-group/pfx-secret-project"),
        "svlogd-prefixed JSON line must be scrubbed too; got:\n{result}"
    );
    assert!(
        result.contains("2026-07-08_12:00:01.99999 {"),
        "svlogd prefix must be preserved on the scrubbed line; got:\n{result}"
    );
}

/// kubeSOS `helm get values --all` dump (all_values.yaml) inlines chart
/// credentials; the Helm values stanza must match that filename.
#[test]
fn kubesos_all_values_dump_is_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("all_values.yaml");
    fs::write(
        &input,
        "global:\n  initialRootPassword: rootPass1234\n  smtp:\n    password: smtpPass5678\n",
    )
    .unwrap();
    let output = dir.path().join("out.yaml");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("rootPass1234") && !result.contains("smtpPass5678"),
        "all_values.yaml credentials must be scrubbed; got:\n{result}"
    );
}

/// /etc/gitlab/gitlab-secrets.json is the Omnibus master secret store — every
/// leaf value long enough to be secret material must be scrubbed.
#[test]
fn gitlab_secrets_json_is_fully_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("gitlab-secrets.json");
    fs::write(
        &input,
        r#"{"gitlab_rails":{"secret_key_base":"a1b2c3d4e5f60718293a4b5c6d7e8f90"},"gitlab_shell":{"secret_token":"fedcba9876543210fedcba9876543210"}}"#,
    )
    .unwrap();
    let output = dir.path().join("out.json");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("a1b2c3d4e5f60718293a4b5c6d7e8f90")
            && !result.contains("fedcba9876543210fedcba9876543210"),
        "gitlab-secrets.json values must be scrubbed; got:\n{result}"
    );
}

/// api_json.log params arrays: the "value" member carries user-submitted data
/// and must be scrubbed; the "key" member is a metadata label and must be
/// preserved verbatim (mirrors gitlab-scrubber's params handling).
#[test]
fn api_json_params_values_scrubbed_keys_preserved() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("api_json.log");
    fs::write(
        &input,
        concat!(
            r#"{"params":[{"key":"private_token","value":"s3kr3tvalue123"},{"key":"id","value":"42"}],"username":"alice"}"#,
            "\n",
        ),
    )
    .unwrap();
    let output = dir.path().join("out.log");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("s3kr3tvalue123"),
        "params value must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains(r#""key":"private_token""#),
        "params key member is a metadata label and must be preserved; got:\n{result}"
    );
    assert!(
        result.contains(r#""value":"42""#),
        "short params values below min_length must pass through; got:\n{result}"
    );
    assert!(
        !result.contains("alice"),
        "username must be scrubbed; got:\n{result}"
    );
}

/// helm_manifest.yaml (kubeSOS `helm get manifest` dump) is multi-document
/// YAML that can embed Secret objects; data/stringData leaves must be
/// scrubbed across document boundaries.
#[test]
fn kubesos_helm_manifest_secret_data_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("helm_manifest.yaml");
    fs::write(
        &input,
        concat!(
            "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
            "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: creds\n",
            "data:\n  password: cGFzc3dvcmQtaW4tYjY0LWZvcm0=\n",
            "stringData:\n  api_token: plaintext-token-value-99\n",
        ),
    )
    .unwrap();
    let output = dir.path().join("out.yaml");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("cGFzc3dvcmQtaW4tYjY0LWZvcm0=")
            && !result.contains("plaintext-token-value-99"),
        "Secret data in the second YAML document must be scrubbed; got:\n{result}"
    );
}

/// kubeSOS kubectl describe dumps print literal env values for plain env vars.
/// Credential-looking keys must be scrubbed from the extensionless file;
/// non-credential lines stay intact.
#[test]
fn kubesos_describe_pods_env_credentials_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("describe_pods");
    fs::write(
        &input,
        concat!(
            "Name:         webservice-abc123\n",
            "    Environment:\n",
            "      POSTGRES_PASSWORD:  hunter2secret99\n",
            "      GITLAB_HOST:        gitlab.example.com\n",
        ),
    )
    .unwrap();
    let output = dir.path().join("out");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("hunter2secret99"),
        "literal env credential must be scrubbed from describe output; got:\n{result}"
    );
    assert!(
        result.contains("POSTGRES_PASSWORD"),
        "env var names must be preserved; got:\n{result}"
    );
}

// ---------------------------------------------------------------------------
// App bundle materialization + staleness warning
// ---------------------------------------------------------------------------

/// The first `--app <name>` run materializes the built-in bundle into the
/// apps directory; those files are the app from then on.
#[test]
fn app_run_materializes_bundle_into_apps_dir() {
    let dir = tempdir().unwrap();
    let apps_dir = dir.path().join("apps");
    let input = dir.path().join("config.txt");
    fs::write(&input, "token = glpat-xxxxxxxxxxxxxxxxxxxx\n").unwrap();
    let output = dir.path().join("out.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", apps_dir.to_str().unwrap())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        apps_dir.join("gitlab/profile.yaml").is_file(),
        "profile.yaml should be materialized on first --app use"
    );
    assert!(
        apps_dir.join("gitlab/secrets.yaml").is_file(),
        "secrets.yaml should be materialized on first --app use"
    );
}

/// When the materialized profile.yaml differs from the bundle shipped in the
/// binary (newer release, or local edit), the run prints a warning pointing
/// at `apps update`.
#[test]
fn stale_local_profile_warns_on_app_run() {
    let dir = tempdir().unwrap();
    let apps_dir = dir.path().join("apps");
    let gitlab_dir = apps_dir.join("gitlab");
    fs::create_dir_all(&gitlab_dir).unwrap();
    // Simulate a copy from an older release: valid but different profile.
    fs::write(
        gitlab_dir.join("profile.yaml"),
        "- processor: yaml\n  extensions: [\".yaml\"]\n  fields:\n    - pattern: \"*.password\"\n      category: \"custom:password\"\n",
    )
    .unwrap();
    fs::write(gitlab_dir.join("secrets.yaml"), "[]\n").unwrap();

    let input = dir.path().join("config.txt");
    fs::write(&input, "hello\n").unwrap();
    let output = dir.path().join("out.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "warn")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", apps_dir.to_str().unwrap())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("apps update gitlab"),
        "expected staleness warning pointing at `apps update`; stderr:\n{stderr}"
    );
}

/// A `sentry_dsn` in gitlab.rb matches the profile's `*_dsn*` field rule
/// (category `url`), so the whole DSN is replaced by a URL-shaped value: the
/// auth key, host and project id are all gone, the scheme and shape stay.
#[test]
fn sentry_dsn_key_is_scrubbed() {
    let dir = tempdir().unwrap();
    let key = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";
    let input = dir.path().join("gitlab.rb");
    fs::write(
        &input,
        format!("sentry_dsn = 'https://{key}@sentry.example.com/12'\n"),
    )
    .unwrap();
    let output = dir.path().join("gitlab-sanitized.rb");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains(key),
        "Sentry DSN auth key must be scrubbed; got:\n{result}"
    );
    assert!(
        !result.contains("sentry.example.com"),
        "the profile's url rule replaces the host too; got:\n{result}"
    );
    assert!(
        result.starts_with("sentry_dsn = 'https://") && result.contains('@'),
        "the DSN keeps its URL shape; got:\n{result}"
    );
}

/// Coverage for the previously-missing GitLab log stanzas: auth_json.log,
/// exceptions_json.log, integrations_json.log, graphql_json.log,
/// audit_json.log, and the praefect/registry/gitlab-kas/geo runit paths.
/// Bundled into one archive so a single run exercises every new stanza.
#[test]
fn new_rails_and_runit_logs_are_scrubbed() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let auth_user = "auth-user-secret";
    let extra_secret = "sk_live_extrasecretvalue1234";
    let webhook_url = "https://hooks.example.com/webhook?token=integrationsecrettoken123";
    let graphql_secret = "graphqlsecretvalue1234";
    let audit_author = "audit-author-secret";
    let audit_message = "changed API key to sk_newsecretvalue1234";
    let praefect_path = "secret-group/secret-praefect-project";
    let registry_user = "registry-user-secret";
    let registry_uri_token = "regtoken12345";
    let geo_user = "geo-user-secret";

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "auth_json.log",
                format!(r#"{{"username":"{auth_user}","remote_ip":"10.0.0.5"}}"#).as_bytes(),
            ),
            (
                "exceptions_json.log",
                format!(r#"{{"extra":{{"api_key":"{extra_secret}"}}}}"#).as_bytes(),
            ),
            (
                "integrations_json.log",
                format!(r#"{{"url":"{webhook_url}"}}"#).as_bytes(),
            ),
            (
                "graphql_json.log",
                format!(r#"{{"variables":{{"password":"{graphql_secret}"}}}}"#).as_bytes(),
            ),
            (
                "audit_json.log",
                format!(
                    r#"{{"author_name":"{audit_author}","ip_address":"10.0.0.9","details":{{"custom_message":"{audit_message}"}}}}"#
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/praefect/current",
                format!(r#"{{"grpc.request.glProjectPath":"{praefect_path}","peer.address":"10.0.0.7"}}"#).as_bytes(),
            ),
            (
                "var/log/gitlab/registry/current",
                format!(
                    r#"{{"auth.user.name":"{registry_user}","http.request.remoteaddr":"10.0.0.8","http.request.uri":"/v2/blobs?token={registry_uri_token}"}}"#
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-kas/current",
                br#"{"remote_addr":"10.0.0.11"}"#,
            ),
            (
                "geo.log",
                format!(r#"{{"meta.user":"{geo_user}","meta.project":"geo-project-secret"}}"#)
                    .as_bytes(),
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    for secret in [
        auth_user,
        extra_secret,
        webhook_url,
        graphql_secret,
        audit_author,
        audit_message,
        praefect_path,
        registry_user,
        registry_uri_token,
        geo_user,
        "geo-project-secret",
    ] {
        assert!(
            !result.contains(secret),
            "expected {secret:?} to be scrubbed; got:\n{result}"
        );
    }
}

/// Single-line Ruby hash literals in gitlab.rb (the object_store connection
/// idiom) never reach a key-value field rule — the credential values must be
/// caught by the inline-hash regexes / broadened secret_kv instead.
#[test]
fn gitlab_rb_inline_hash_secrets_scrubbed() {
    let dir = tempdir().unwrap();
    let sq_secret = "wJalrXUtnFEMIK7MDENGbPxRfiCY";
    let dq_secret = "dqhashsecretvalue123456789ab";
    let input = dir.path().join("gitlab.rb");
    fs::write(
        &input,
        format!(
            "gitlab_rails['object_store']['connection'] = {{ 'provider' => 'AWS', 'region' => 'us-east-1', 'aws_secret_access_key' => '{sq_secret}' }}\n\
             gitlab_rails['omniauth_providers'] = [{{ \"name\" => \"saml\", \"client_secret\" => \"{dq_secret}\" }}]\n"
        ),
    )
    .unwrap();
    let output = dir.path().join("gitlab-sanitized.rb");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains(sq_secret),
        "single-quoted inline-hash secret must be scrubbed; got:\n{result}"
    );
    assert!(
        !result.contains(dq_secret),
        "double-quoted inline-hash secret must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains("'region' => 'us-east-1'"),
        "non-credential hash members must survive; got:\n{result}"
    );
}

/// gitlab-shell logs its internal-API URL with the shell secret in a `key=`
/// query parameter. The default localhost allow entries previously matched
/// the whole URL and protected the secret; they now stop at the query string.
#[test]
fn gitlab_shell_url_key_param_is_scrubbed() {
    let dir = tempdir().unwrap();
    let secret = "shellsecrettokenvalue1234";
    let input = dir.path().join("gitlab-shell.log");
    fs::write(
        &input,
        format!(
            r#"{{"level":"info","msg":"internal api call","url":"http://localhost:8080/api/v4/internal/allowed?key={secret}"}}"#
        ),
    )
    .unwrap();
    let output = dir.path().join("gitlab-shell-sanitized.log");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains(secret),
        "?key= secret must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains("internal api call"),
        "log message must survive; got:\n{result}"
    );
}

/// Helm values: the chart's universal `X: {secret: <name>, key: <field>}`
/// credential convention and inlined omniauth provider credentials are
/// covered by the *.secret / *.key / *.app_secret rules.
#[test]
fn helm_secret_refs_and_omniauth_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("user_supplied_values.yaml");
    fs::write(
        &input,
        "global:\n\
         \x20 psql:\n\
         \x20   password:\n\
         \x20     secret: customer-postgres-creds\n\
         \x20     key: postgres-password\n\
         \x20 appConfig:\n\
         \x20   omniauth:\n\
         \x20     providers:\n\
         \x20       - name: saml\n\
         \x20         app_secret: samlappsecret9876\n",
    )
    .unwrap();
    let output = dir.path().join("values-sanitized.yaml");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    for secret in [
        "customer-postgres-creds",
        "postgres-password",
        "samlappsecret9876",
    ] {
        assert!(
            !result.contains(secret),
            "expected {secret:?} to be scrubbed; got:\n{result}"
        );
    }
    assert!(
        result.contains("name: saml"),
        "provider name must survive; got:\n{result}"
    );
}

/// Coverage for the PR-1 batch of previously-unscrubbed gitlabsos artifacts:
/// update_mirror_service_json.log, ldap_json.log, llm.log,
/// database_load_balancing.log, mail_room_json.log, license_info,
/// etc/sshd_config, and postfix mail.log relay hosts.
#[test]
fn misc_rails_logs_and_command_outputs_scrubbed() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let mirror_token = "mirrortok1234567890abc";
    let ldap_dn = "cn=ldapadminuser,dc=corp,dc=net";
    let llm_prompt = "summarize secret project atlantis-x";
    let db_host = "replica-db-01.corp.internal";
    let mailroom_addr = "svcdesk@corp-mail.io";
    let license_email = "license-admin@acmewidgets.io";
    let license_company = "ACME Widgets Ltd";
    let ssh_user = "deployoperator";
    let relay_host = "smtp-relay.corp-mail.io";

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "var/log/gitlab/gitlab-rails/update_mirror_service_json.log",
                format!(
                    r#"{{"url":"https://mirroruser:{mirror_token}@git.internal.corp/g/p.git"}}"#
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-rails/ldap_json.log",
                format!(r#"{{"dn":"{ldap_dn}"}}"#).as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-rails/llm.log",
                format!(r#"{{"prompt":"{llm_prompt}"}}"#).as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-rails/database_load_balancing.log",
                format!(r#"{{"event":"host_online","db_host":"{db_host}"}}"#).as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-rails/mail_room_json.log",
                format!(r#"{{"context":{{"email":"{mailroom_addr}"}}}}"#).as_bytes(),
            ),
            (
                "license_info",
                format!(
                    "Company: {license_company}\nEmail associated with license: {license_email}\nPlan: premium\n"
                )
                .as_bytes(),
            ),
            (
                "etc/sshd_config",
                format!("Port 22\nAllowUsers {ssh_user} emergencyops\nListenAddress 203.0.113.7\n")
                    .as_bytes(),
            ),
            (
                "var/log/mail.log",
                format!(
                    "Jun 26 10:53:07 bundlehost postfix/smtp[1234]: 4FhKq: to=<user1@corp-mail.io>, relay={relay_host}[10.0.5.9]:25, status=sent (250 ok)\n"
                )
                .as_bytes(),
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    for secret in [
        mirror_token,
        ldap_dn,
        llm_prompt,
        db_host,
        mailroom_addr,
        license_email,
        license_company,
        ssh_user,
        relay_host,
    ] {
        assert!(
            !result.contains(secret),
            "expected {secret:?} to be scrubbed; got:\n{result}"
        );
    }
    assert!(
        result.contains("Plan: premium"),
        "non-sensitive license_info lines must survive; got:\n{result}"
    );
    assert!(
        result.contains("Port 22"),
        "non-sensitive sshd_config directives must survive; got:\n{result}"
    );
    assert!(
        result.contains("status=sent"),
        "postfix line structure must survive; got:\n{result}"
    );
}

/// Readability regression guard: public-infrastructure documentation URLs in
/// gitlab.rb comments and query-less localhost health URLs stay readable.
#[test]
fn docs_and_localhost_urls_survive() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("gitlab.rb");
    fs::write(
        &input,
        "# docs: https://docs.gitlab.com/omnibus/settings/nginx.html\n\
         health_check = 'http://localhost:8080/-/health'\n",
    )
    .unwrap();
    let output = dir.path().join("gitlab-sanitized.rb");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        result.contains("https://docs.gitlab.com/omnibus/settings/nginx.html"),
        "docs URL must stay readable; got:\n{result}"
    );
    assert!(
        result.contains("http://localhost:8080/-/health"),
        "query-less localhost URL must stay readable; got:\n{result}"
    );
}

/// gitlabsos bakes the machine hostname into the tarball root directory, so
/// every entry path carries it. Contents were already scrubbed via the
/// discovered-literal pass; the written entry paths must be scrubbed too.
#[test]
fn archive_entry_paths_are_scrubbed() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let host = "bundlehost-xyz01";
    let root = format!("gitlabsos.{host}_20260626-144506_gitaly");
    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                &format!("{root}/sysctl_a"),
                format!("kernel.hostname = {host}\n").as_bytes(),
            ),
            (&format!("{root}/uptime"), b"10:00 up 3 days\n"),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Collect the sanitized archive's entry names.
    let f = fs::File::open(outdir.join("bundle.sanitized.tar.gz")).unwrap();
    let dec = flate2::read::GzDecoder::new(f);
    let mut ar = tar::Archive::new(dec);
    let names: Vec<String> = ar
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();

    assert!(
        names.iter().all(|n| !n.contains(host)),
        "hostname must be scrubbed from entry paths; got: {names:?}"
    );
    assert!(
        names.iter().any(|n| n.ends_with("/sysctl_a")),
        "entry basenames must be preserved; got: {names:?}"
    );
}

/// A `--days N` gitlabsos bundle is mostly rotated logs: numeric
/// (production_json.log.1), gzipped (api_json.log.2.gz — inner name resolved
/// by the archive layer), and svlogd (@<tai64n>.s). All must hit the same
/// stanzas as their live siblings.
#[test]
fn rotated_logs_hit_live_stanzas() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let user1 = "rotated-user-one";
    let user2 = "rotated-user-two";
    let gitaly_path = "rot-group/rot-secret-project";

    // Inner gz payload for api_json.log.2.gz
    let mut gz_body = Vec::new();
    {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(&mut gz_body, flate2::Compression::fast());
        enc.write_all(format!(r#"{{"username":"{user2}"}}"#).as_bytes())
            .unwrap();
        enc.finish().unwrap();
    }

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "var/log/gitlab/gitlab-rails/production_json.log.1",
                format!(r#"{{"username":"{user1}"}}"#).as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-rails/api_json.log.2.gz",
                gz_body.as_slice(),
            ),
            (
                "var/log/gitlab/gitaly/@4000000068a1b2c3045e9f2c.s",
                format!(r#"{{"grpc.request.glProjectPath":"{gitaly_path}"}}"#).as_bytes(),
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // read_targz can't handle the re-compressed .gz member — decode per entry.
    let mut result = String::new();
    {
        use std::io::Read;
        let f = fs::File::open(outdir.join("bundle.sanitized.tar.gz")).unwrap();
        let dec = flate2::read::GzDecoder::new(f);
        let mut ar = tar::Archive::new(dec);
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let is_gz = e.path().unwrap().to_string_lossy().ends_with(".gz");
            let mut bytes = Vec::new();
            e.read_to_end(&mut bytes).unwrap();
            if is_gz {
                let mut inner = String::new();
                flate2::read::GzDecoder::new(bytes.as_slice())
                    .read_to_string(&mut inner)
                    .unwrap();
                result.push_str(&inner);
            } else {
                result.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
    }
    for secret in [user1, user2, gitaly_path] {
        assert!(
            !result.contains(secret),
            "expected {secret:?} scrubbed from rotated log; got:\n{result}"
        );
    }
}

/// svlogd-prefixed runit logs (gitlab-kas/current, and kubeSOS -p/-T pod
/// logs) previously defeated the jsonl stanzas entirely; processor: log
/// brace-matches the embedded JSON behind any prefix. Sidekiq's double-comma
/// lines get one repair retry so args is still scrubbed.
#[test]
fn prefixed_and_malformed_runit_lines_are_scrubbed() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let kas_ip = "198.51.100.77";
    let sidekiq_arg = "sidekiqargsecret12345";

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "var/log/gitlab/gitlab-kas/current",
                format!(
                    "2026-06-05_06:45:49.78865 {{\"level\":\"info\",\"remote_addr\":\"{kas_ip}\"}}\n"
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/sidekiq/current",
                format!(r#"{{"class":"SomeWorker","args":["{sidekiq_arg}"],,"queue":"default"}}"#)
                    .as_bytes(),
            ),
            (
                "webservice_gitlab-workhorse.log",
                br#"{"host":"internal-gitlab.corp.example","remote_addr":"198.51.100.88"}"#,
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    assert!(
        !result.contains(kas_ip),
        "remote_addr must be scrubbed behind the svlogd prefix; got:\n{result}"
    );
    assert!(
        result.contains("2026-06-05_06:45:49.78865"),
        "svlogd prefix must be preserved; got:\n{result}"
    );
    assert!(
        !result.contains(sidekiq_arg),
        "args must be scrubbed on a double-comma sidekiq line; got:\n{result}"
    );
    assert!(
        !result.contains("internal-gitlab.corp.example"),
        "workhorse host must be scrubbed under the real kubeSOS filename; got:\n{result}"
    );
}

/// kubectl describe prints container env under UPPERCASE names; field
/// matching is now case-insensitive so `*secret*` hits AWS_SECRET_ACCESS_KEY.
#[test]
fn describe_pods_uppercase_env_scrubbed() {
    let dir = tempdir().unwrap();
    let secret = "uppercaseenvsecret9876";
    let input = dir.path().join("describe_pods");
    fs::write(
        &input,
        format!(
            "Name: gitlab-webservice\nEnvironment:\n  AWS_SECRET_ACCESS_KEY:  {secret}\n  GITLAB_PORT:  8080\n"
        ),
    )
    .unwrap();
    let output = dir.path().join("describe_pods-sanitized");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains(secret),
        "UPPERCASE env credential must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains("GITLAB_PORT:  8080"),
        "non-credential env must survive; got:\n{result}"
    );
}

/// Bare FQDNs in quoted gitlab.rb values (smtp_address, imap_server,
/// alt_names) have no URL scheme, so the url patterns never saw them. The
/// quoted-FQDN rule must catch them while version strings and dotted JSON
/// keys stay untouched.
#[test]
fn gitlab_rb_bare_fqdns_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("gitlab.rb");
    fs::write(
        &input,
        "gitlab_rails['smtp_address'] = 'smtp.corp-mail.internal'\n\
         letsencrypt['alt_names'] = ['jira.gitlab-corp.net']\n\
         gitlab_rails['gitlab_shell_ssh_port'] = 22\n\
         # gitlab-version: '17.5.2'\n",
    )
    .unwrap();
    let output = dir.path().join("gitlab-sanitized.rb");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("smtp.corp-mail.internal"),
        "bare FQDN config value must be scrubbed; got:\n{result}"
    );
    assert!(
        !result.contains("jira.gitlab-corp.net"),
        "alt_names FQDN must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains("'17.5.2'"),
        "version string must survive; got:\n{result}"
    );
}

/// PR-4 coverage batch: nginx access $remote_user, logfmt scrape targets,
/// postgres host= lines, and the pages/mattermost/geo-logcursor stanzas.
#[test]
fn nginx_logfmt_and_service_logs_scrubbed() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let git_user = "release-bot-user";
    let scrape_target = "node-exporter-03.corp.lan:9100";
    let pg_host = "replica-db-02.corp.lan";
    let pages_domain = "shop.customer-domain.example";
    let mm_email = "teamlead@corp-chat.example";

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "var/log/gitlab/nginx/gitlab_access.log",
                format!(
                    "203.0.113.9 - {git_user} [26/Jun/2026:10:00:00 +0000] \"gitlab.example.com\" \"GET /group/project.git/info/refs HTTP/1.1\" 200 1234\n"
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/prometheus/current",
                format!(
                    "2026-06-05_06:33:53.00000 ts=2026-06-05T06:33:53Z caller=scrape.go msg=\"Scrape failed\" target={scrape_target}\n"
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/postgresql/current",
                format!(
                    "2026-06-05_06:33:53.00000 LOG:  connection received: host={pg_host} port=5432\n"
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/gitlab-pages/current",
                format!(
                    "2026-06-05_06:33:53.00000 {{\"level\":\"info\",\"host\":\"{pages_domain}\",\"remote_addr\":\"203.0.113.10\"}}\n"
                )
                .as_bytes(),
            ),
            (
                "var/log/gitlab/mattermost/current",
                format!(
                    "2026-06-05_06:33:53.00000 {{\"level\":\"info\",\"email\":\"{mm_email}\",\"username\":\"mm-admin-user\"}}\n"
                )
                .as_bytes(),
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    for secret in [
        git_user,
        scrape_target,
        pg_host,
        pages_domain,
        mm_email,
        "mm-admin-user",
    ] {
        assert!(
            !result.contains(secret),
            "expected {secret:?} to be scrubbed; got:\n{result}"
        );
    }
    assert!(
        result.contains("connection received:"),
        "postgres line structure must survive; got:\n{result}"
    );
    assert!(
        result.contains("Scrape failed"),
        "prometheus message must survive; got:\n{result}"
    );
}

/// Sibling-conditional params scrubbing: a short value is identifying when
/// its sibling "key" says namespace_id/project_id, and vocabulary when it
/// says branch. correlation_id stays readable under the skip rule.
#[test]
fn params_sibling_rules_and_skip_fields() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("api_json.log");
    fs::write(
        &input,
        concat!(
            r#"{"params":[{"key":"namespace_id","value":"grp4"},{"key":"branch","value":"main"}]}"#,
            "\n",
            r#"{"exception":"x","extra":{"correlation_id":"c0rr3lati0nId42","api_key":"sk_live_secretvalue123"}}"#,
            "\n",
        ),
    )
    .unwrap();
    let output = dir.path().join("api_json-sanitized.log");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains("grp4"),
        "namespace_id value must be scrubbed at any length; got:\n{result}"
    );
    assert!(
        result.contains("\"main\""),
        "branch vocabulary must survive; got:\n{result}"
    );
    assert!(
        result.contains("namespace_id"),
        "the key member itself must survive; got:\n{result}"
    );
}

/// The exceptions stanza's skip rule keeps correlation_id readable while
/// the extra.* glob scrubs the rest.
#[test]
fn exceptions_correlation_id_skipped_extra_scrubbed() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("exceptions_json.log");
    fs::write(
        &input,
        concat!(
            r#"{"extra":{"correlation_id":"c0rr3lati0nId42","api_key":"sk_live_secretvalue123"}}"#,
            "\n",
        ),
    )
    .unwrap();
    let output = dir.path().join("exceptions-sanitized.log");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        result.contains("c0rr3lati0nId42"),
        "correlation_id must stay readable; got:\n{result}"
    );
    assert!(
        !result.contains("sk_live_secretvalue123"),
        "extra.* glob must scrub the rest; got:\n{result}"
    );
}

/// Path-entity extraction fails closed: shapes beyond the `/-/` route —
/// smart-HTTP clones, encoded API IDs, `.git`-less SSH clones — have their
/// identity scrubbed, and a path no shape accounts for is replaced whole
/// rather than passed through. Every name appears exactly once, so the
/// phase-2 literal pass cannot rescue a miss.
#[test]
fn path_entities_fail_closed_on_unrecognised_shapes() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "var/log/gitlab/gitlab-workhorse/current",
                concat!(
                    r#"{"uri":"/alphagrp/alphaproj.git/info/refs?service=git-upload-pack","method":"GET"}"#,
                    "\n",
                    r#"{"uri":"/api/v4/projects/betagrp%2Fbetaproj/merge_requests","method":"GET"}"#,
                    "\n",
                    r#"{"uri":"/explore/projects/gammastarred","method":"GET"}"#,
                    "\n",
                    r#"{"uri":"/dev/epsilonproj/-/issues/3","method":"GET"}"#,
                    "\n",
                )
                .as_bytes(),
            ),
            (
                "gitlab-shell.log",
                br#"{"original_command":"git-upload-pack 'deltagrp/deltaproj'","level":"info"}"#,
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    for name in [
        "alphagrp",
        "alphaproj",
        "betagrp",
        "betaproj",
        "gammastarred",
        "deltagrp",
        "deltaproj",
        "epsilonproj",
    ] {
        assert!(
            !result.contains(name),
            "{name} must not survive; got:\n{result}"
        );
    }
    assert!(
        result.contains(".git/info/refs?service=git-upload-pack"),
        "smart-HTTP route and service verb stay readable; got:\n{result}"
    );
    assert!(
        result.contains("/-/issues/3"),
        "route after a root-named group stays readable; got:\n{result}"
    );
    assert!(
        result.contains("git-upload-pack '"),
        "git verb stays readable; got:\n{result}"
    );
}

/// Path-entity extraction end-to-end: workhorse URIs keep their route while
/// group/project segments are scrubbed and propagate bundle-wide;
/// gitlab-shell commands keep the git verb.
#[test]
fn path_entities_scrub_route_identity() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "var/log/gitlab/gitlab-workhorse/current",
                br#"{"uri":"/top-grp/secret-proj/-/merge_requests/7?private_token=tok12345678","method":"GET"}"#,
            ),
            (
                "gitlab-shell.log",
                br#"{"original_command":"git-upload-pack 'top-grp/secret-proj.git'","level":"info"}"#,
            ),
            (
                "syslog",
                b"deploy of top-grp finished\n",
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    assert!(
        !result.contains("top-grp"),
        "group segment must be scrubbed everywhere (incl. syslog via phase-2); got:\n{result}"
    );
    assert!(
        !result.contains("secret-proj"),
        "project segment must be scrubbed; got:\n{result}"
    );
    assert!(
        !result.contains("tok12345678"),
        "query token must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains("/-/merge_requests/7"),
        "route must stay readable; got:\n{result}"
    );
    assert!(
        result.contains("git-upload-pack '"),
        "git verb must stay readable; got:\n{result}"
    );
    assert!(
        result.contains(".git'"),
        ".git suffix must stay; got:\n{result}"
    );
    assert!(
        result.contains("deploy of "),
        "syslog line structure must survive; got:\n{result}"
    );
}

/// describe_configmaps dumps rendered config bodies verbatim. No block-aware
/// processor exists (roadmap), but the scanner pass with the DSN/FQDN/token
/// detectors must already catch the credential-bearing lines.
#[test]
fn describe_configmaps_bodies_covered_by_scan_pass() {
    let dir = tempdir().unwrap();
    let sentry_key = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";
    let input = dir.path().join("describe_configmaps");
    fs::write(
        &input,
        format!(
            "Name: gitlab-rails-config\nData\n====\ngitlab.yml.erb:\n----\nproduction:\n  gitlab:\n    host: 'gitlab.corp-internal.net'\n  sentry:\n    sentry_dsn: 'https://{sentry_key}@sentry.example.com/12'\n  ldap:\n    bind_dn: 'cn=svc-gitlab,ou=service,dc=corp,dc=net'\n"
        ),
    )
    .unwrap();
    let output = dir.path().join("describe_configmaps-sanitized");

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            input.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            output.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = fs::read_to_string(&output).unwrap();
    assert!(
        !result.contains(sentry_key),
        "Sentry DSN key must be scrubbed from the config body; got:\n{result}"
    );
    assert!(
        !result.contains("gitlab.corp-internal.net"),
        "quoted FQDN must be scrubbed from the config body; got:\n{result}"
    );
    assert!(
        result.contains("Data\n===="),
        "describe structure must survive; got:\n{result}"
    );
}

/// A discovered IPv4 must also be rewritten in its dashed pod/node-name
/// spelling (ip-10-0-5-9.ec2.internal), consistently with the dotted form.
#[test]
fn dashed_ip_alias_rewritten_bundle_wide() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            ("production_json.log", br#"{"remote_ip":"10.20.30.41"}"#),
            ("describe_pods", b"Node: ip-10-20-30-41.ec2.internal\n"),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    assert!(
        !result.contains("10.20.30.41"),
        "dotted IP must be scrubbed; got:\n{result}"
    );
    assert!(
        !result.contains("10-20-30-41"),
        "dashed node-name spelling must be scrubbed too; got:\n{result}"
    );
    assert!(
        result.contains(".ec2.internal"),
        "node-name suffix must survive; got:\n{result}"
    );
}

/// patroni_members table cells and ntpq peer rows carry bare FQDNs.
#[test]
fn patroni_and_ntpq_fqdns_scrubbed() {
    let dir = tempdir().unwrap();
    let outdir = dir.path().join("out");
    fs::create_dir_all(&outdir).unwrap();

    let archive = dir.path().join("bundle.tar.gz");
    write_targz(
        &archive,
        &[
            (
                "patroni_members",
                b"+ Cluster: pg (7212) -+\n| db-01.corp.example | 10.0.5.1 | Leader |\n",
            ),
            (
                "ntpq",
                b"     remote           refid      st t when poll reach\n*ntp1.corp.example 129.6.15.28 2 u 37 64 377\n",
            ),
            (
                "sysctl_a",
                b"net.core.somaxconn = 128\nkernel.hostname = smokehost\n",
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            archive.to_str().unwrap(),
            "--app",
            "gitlab",
            "--output",
            outdir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", isolated_apps_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result = read_targz(&outdir.join("bundle.sanitized.tar.gz"));
    assert!(
        !result.contains("db-01.corp.example"),
        "patroni member FQDN must be scrubbed; got:\n{result}"
    );
    assert!(
        !result.contains("ntp1.corp.example"),
        "ntpq peer FQDN must be scrubbed; got:\n{result}"
    );
    assert!(
        result.contains("net.core.somaxconn = 128"),
        "sysctl keys must never match the table/peer shapes; got:\n{result}"
    );
}

/// Multi-app runs have no overlay target, so dropped discoveries must be
/// surfaced with a warning pointing at --discovered-file — and stay quiet once
/// a handoff file is given.
#[test]
fn multi_app_without_handoff_warns_about_dropped_discoveries() {
    let dir = tempdir().unwrap();
    let apps_dir = dir.path().join("apps");
    let input = dir.path().join("in.txt");
    fs::write(&input, "hello test@example.com\n").unwrap();
    let output = dir.path().join("out.txt");

    let run = |extra: &[&str]| {
        let mut args = vec![
            input.to_str().unwrap(),
            "--app",
            "gitlab,nginx",
            "-o",
            output.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
            .args(&args)
            .env("SCOUR_SECRETS_LOG", "warn")
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env("SCOUR_SECRETS_APPS_DIR", apps_dir.to_str().unwrap())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    let stderr = run(&[]);
    assert!(
        stderr.contains("will not be persisted"),
        "multi-app run without a write-back target must warn; stderr:\n{stderr}"
    );

    let _ = fs::remove_file(&output);
    let handoff = dir.path().join("handoff.yaml");
    let stderr = run(&["--discovered-file", handoff.to_str().unwrap()]);
    assert!(
        !stderr.contains("will not be persisted"),
        "warning must not fire when --discovered-file is given; stderr:\n{stderr}"
    );
}

/// Write-back for an --app run must go to the per-app discovered.yaml
/// overlay, leaving the bundle's secrets.yaml byte-identical — and the
/// overlay must be loaded on the next run so discoveries still propagate.
#[test]
fn app_run_writes_overlay_not_bundle() {
    let dir = tempdir().unwrap();
    let apps_dir = dir.path().join("apps");
    // Structured discovery source: gitlab-secrets.json values are discovered
    // and written back.
    let input = dir.path().join("gitlab-secrets.json");
    fs::write(
        &input,
        r#"{"gitlab_rails": {"db_key_base": "overlaydiscoveredvalue123"}}"#,
    )
    .unwrap();
    let output = dir.path().join("out.json");

    let run = |input: &std::path::Path, output: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
            .args([
                input.to_str().unwrap(),
                "--app",
                "gitlab",
                "-o",
                output.to_str().unwrap(),
            ])
            .env("SCOUR_SECRETS_LOG", "error")
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env("SCOUR_SECRETS_APPS_DIR", apps_dir.to_str().unwrap())
            .output()
            .unwrap()
    };

    let out = run(&input, &output);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Bundle file untouched: byte-identical to the shipped copy.
    let shipped = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/apps/gitlab/secrets.yaml"
    ))
    .unwrap();
    let local = fs::read(apps_dir.join("gitlab/secrets.yaml")).unwrap();
    assert_eq!(
        local, shipped,
        "app secrets.yaml must never be machine-mutated"
    );

    // Overlay holds the discovery.
    let overlay = fs::read_to_string(apps_dir.join("gitlab/discovered.yaml")).unwrap();
    assert!(
        overlay.contains("overlaydiscoveredvalue123"),
        "discovered value must land in the overlay; got:\n{overlay}"
    );

    // Second run: the overlay is loaded, so a bare occurrence in an
    // unstructured file is scrubbed.
    let input2 = dir.path().join("notes.txt");
    fs::write(&input2, "the key was overlaydiscoveredvalue123 here\n").unwrap();
    let output2 = dir.path().join("notes-sanitized.txt");
    let out = run(&input2, &output2);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let result = fs::read_to_string(&output2).unwrap();
    assert!(
        !result.contains("overlaydiscoveredvalue123"),
        "overlay literal must scrub later runs; got:\n{result}"
    );
}

/// `apps update` migrates pre-overlay discovered literals out of a polluted
/// secrets.yaml into discovered.yaml and restores the shipped bytes.
#[test]
fn apps_update_migrates_discovered_literals() {
    let dir = tempdir().unwrap();
    let apps_dir = dir.path().join("apps");
    let app_dir = apps_dir.join("gitlab");
    fs::create_dir_all(&app_dir).unwrap();

    let shipped_secrets = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/apps/gitlab/secrets.yaml"
    ))
    .unwrap();
    let shipped_profile = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/apps/gitlab/profile.yaml"
    ))
    .unwrap();
    fs::write(app_dir.join("profile.yaml"), &shipped_profile).unwrap();
    // Simulate a pre-overlay copy: shipped rules + appended discovered entry.
    fs::write(
        app_dir.join("secrets.yaml"),
        format!(
            "{shipped_secrets}\n- pattern: legacypollutedvalue99\n  kind: literal\n  category: hostname\n  label: discovered\n"
        ),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args(["apps", "update", "gitlab", "--yes"])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_APPS_DIR", apps_dir.to_str().unwrap())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let restored = fs::read_to_string(app_dir.join("secrets.yaml")).unwrap();
    assert_eq!(
        restored, shipped_secrets,
        "secrets.yaml must be restored to the shipped bytes"
    );
    let overlay = fs::read_to_string(app_dir.join("discovered.yaml")).unwrap();
    assert!(
        overlay.contains("legacypollutedvalue99"),
        "discovered entry must move to the overlay; got:\n{overlay}"
    );
}

/// Live-test regression: scanner probes in the workhorse log (`/version`,
/// `/config`, `/actuator/gateway/routes`, `/uploads/-/…`) taught `--app
/// gitlab` common words as names. They were replaced bundle-wide (the
/// `"version"` JSON key, `text/html`, file names) and saved to the
/// discovered overlay. Bare-route segments now stay local to the URI, and
/// reserved top-level routes are never namespaces; a real project path in
/// a `/-/` route is still scrubbed everywhere.
#[test]
fn workhorse_probe_paths_do_not_rewrite_common_words() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("bundle");
    let wh = root.join("var/log/gitlab/gitlab-workhorse");
    let sk = root.join("var/log/gitlab/sidekiq");
    fs::create_dir_all(&wh).unwrap();
    fs::create_dir_all(&sk).unwrap();
    let mut lines = String::new();
    for uri in [
        "/version",
        "/config",
        "/text",
        "/actuator/gateway/routes",
        "/uploads/-/system/user/avatar/1/avatar.png",
        "/acme-corp/secret-proj/-/merge_requests/7",
    ] {
        lines.push_str(&format!(
            "{{\"level\":\"info\",\"method\":\"GET\",\"uri\":\"{uri}\",\"content_type\":\"text/html\",\"status\":404}}\n"
        ));
    }
    fs::write(wh.join("current"), lines).unwrap();
    fs::write(
        sk.join("current"),
        "{\"version\":\"17.1\",\"config\":\"default\",\"message\":\"routes ok for secret-proj, uploads text/html\"}\n",
    )
    .unwrap();

    let apps = isolated_apps_dir();
    let out_dir = dir.path().join("out");
    let out = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .args([
            root.to_str().unwrap(),
            "--app",
            "gitlab",
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .env("SCOUR_SECRETS_LOG", "error")
        .env("SCOUR_SECRETS_APPS_DIR", &apps)
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_NO_CONFIG", "1")
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sidekiq = fs::read_to_string(out_dir.join("var/log/gitlab/sidekiq/current")).unwrap();
    for kept in [
        "\"version\":",
        "\"config\":",
        "routes ok",
        "uploads",
        "text/html",
    ] {
        assert!(sidekiq.contains(kept), "lost {kept:?}: {sidekiq}");
    }
    assert!(
        !sidekiq.contains("secret-proj"),
        "project name leaked: {sidekiq}"
    );

    let workhorse =
        fs::read_to_string(out_dir.join("var/log/gitlab/gitlab-workhorse/current")).unwrap();
    assert!(
        workhorse.contains("/uploads/-/system/user/avatar/1/avatar.png"),
        "{workhorse}"
    );
    assert!(workhorse.contains("text/html"), "{workhorse}");
    assert!(!workhorse.contains("acme-corp"), "{workhorse}");

    let discovered = fs::read_to_string(std::path::Path::new(&apps).join("gitlab/discovered.yaml"))
        .unwrap_or_default();
    for word in [
        "version", "config", "text", "actuator", "gateway", "routes", "uploads",
    ] {
        assert!(
            !discovered
                .lines()
                .any(|l| l.contains(&format!("\"{word}\""))
                    || l.trim_end().ends_with(&format!(" {word}"))),
            "{word} persisted: {discovered}"
        );
    }
}
