//! Structured files with no `--profile` and no app profile that matches them.
//!
//! JSON, YAML, TOML and env content is parsed even without a profile, so:
//!
//! - the field-name signals (`password`, `secret`, `token`, …) flag
//!   high-entropy values by their key, as the docs promise;
//! - `--strict` stops on content that does not parse instead of quietly
//!   scanning it as text.
//!
//! Every run is zero-config: a fresh config dir, so the default secrets file
//! is created and used exactly as on a first run.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

/// High-entropy values no default pattern recognises by shape.
const V1: &str = "Zx81Ab27Kq09Lm55Pq3Rt7Vb2Nm8Wc4XyT6uJ9pQ";
const V2: &str = "qR7tY2uI9oP4aS6dF1gH8jK3lZ5xC0vB7nM2wE4r";

struct Home {
    dir: TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, content).unwrap();
        p
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
        let cfg = self.path("cfg");
        c.current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", &cfg)
            .env("APPDATA", &cfg)
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env_remove("SCOUR_SECRETS_CONFIG")
            .env("SCOUR_SECRETS_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// Sanitize `input` from stdin as `format`, output to stdout.
    fn stdin(&self, format: &str, input: &str, extra: &[&str]) -> Output {
        let mut child = self
            .cmd()
            .args(["-f", format, "-o", "-", "--no-write-back"])
            .args(extra)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Sanitize the file `name` into `out/`.
    fn file(&self, name: &str, extra: &[&str]) -> Output {
        fs::create_dir_all(self.path("out")).unwrap();
        self.cmd()
            .arg(self.path(name))
            .arg("-o")
            .arg(self.path("out"))
            .arg("--no-write-back")
            .args(extra)
            .output()
            .unwrap()
    }

    fn out_entries(&self) -> Vec<String> {
        fs::read_dir(self.path("out"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn sanitized(o: &Output) -> String {
    assert!(o.status.success(), "run failed: {}", stderr(o));
    stdout(o)
}

fn assert_redacted(out: &str, values: &[&str], kept: &[&str]) {
    for v in values {
        assert!(!out.contains(v), "value survived: {out}");
    }
    for k in kept {
        assert!(out.contains(k), "{k:?} must survive: {out}");
    }
}

// ---------------------------------------------------------------------------
// Field-name signals without a profile
// ---------------------------------------------------------------------------

#[test]
fn json_key_names_flag_high_entropy_values_without_a_profile() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "json",
        &format!(r#"{{"token":"{V1}","nested":{{"secret":"{V2}"}},"name":"plain-name"}}"#),
        &[],
    ));
    assert_redacted(
        &out,
        &[V1, V2],
        &[r#""token""#, r#""secret""#, "plain-name"],
    );
}

#[test]
fn yaml_key_names_flag_high_entropy_values_without_a_profile() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "yaml",
        &format!("# config\nauth:\n  token: {V1}\nclient_secret: {V2}\nname: plain-name\n"),
        &[],
    ));
    assert_redacted(&out, &[V1, V2], &["# config", "token:", "plain-name"]);
}

#[test]
fn toml_key_names_flag_high_entropy_values_without_a_profile() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "toml",
        &format!("[auth]\ntoken = \"{V1}\"\nname = \"plain-name\"\n"),
        &[],
    ));
    assert_redacted(&out, &[V1], &["[auth]", "token =", "plain-name"]);
}

#[test]
fn env_key_names_flag_high_entropy_values_without_a_profile() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "env",
        &format!("API_TOKEN={V1}\nAPP_NAME=plain-name\n"),
        &[],
    ));
    assert_redacted(&out, &[V1], &["API_TOKEN=", "APP_NAME=plain-name"]);
}

#[test]
fn dotenv_file_names_are_parsed_without_a_profile() {
    let h = Home::new();
    h.write(".env.production", &format!("API_TOKEN={V1}\n"));
    let out = h.file(".env.production", &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let entries = h.out_entries();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let text = fs::read_to_string(h.path("out").join(&entries[0])).unwrap();
    assert_redacted(&text, &[V1], &["API_TOKEN="]);
}

#[test]
fn no_field_signal_turns_the_key_name_check_off() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "json",
        &format!(r#"{{"token":"{V1}"}}"#),
        &["--no-field-signal"],
    ));
    assert!(out.contains(V1), "--no-field-signal must leave it: {out}");
}

/// Parsing the file must not lose what the `password=`/`api_key=` patterns
/// caught when it was scanned as text: those patterns stand down inside a
/// structured pass, so the fallback profiles carry the same keys as rules.
#[test]
fn key_value_patterns_still_apply_when_the_file_is_parsed() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "json",
        r#"{"db_password":"hunter22x","aws":{"secret_access_key":"aaaaaaaaaaaaaaaaaaaa"},"password_policy":"must be long enough"}"#,
        &["--no-field-signal"],
    ));
    assert_redacted(
        &out,
        &["hunter22x", "aaaaaaaaaaaaaaaaaaaa"],
        &[r#""db_password""#, "must be long enough"],
    );
}

#[test]
fn a_file_that_does_not_parse_is_still_scanned_as_text() {
    let h = Home::new();
    let o = h.stdin("json", &format!("{{\"a\": \"password={V1}\" "), &[]);
    let out = sanitized(&o);
    assert!(
        !out.contains(V1),
        "fallback scanner must still redact: {out}"
    );
    assert!(!stderr(&o).contains(V1), "warning must not echo values");
}

/// `password=…` and `api_key=…` inside other values and in comments: the
/// key-value patterns must keep catching them in a parsed file, which they
/// did when the file was scanned as text.
#[test]
fn key_value_secrets_inside_values_and_comments_are_redacted() {
    let h = Home::new();
    let json = r#"{"conn":"Server=db;User=sa;Password=Hunter2Hunter2;","cmd":"mysql --password=Pa55wordZZ9 -h x","note":"api_key=AbCdEfGhIjKlMnOpQrSt12"}"#;
    let out = sanitized(&h.stdin("json", json, &[]));
    assert_redacted(
        &out,
        &["Hunter2Hunter2", "Pa55wordZZ9", "AbCdEfGhIjKlMnOpQrSt12"],
        &["Password=", "--password=", "api_key="],
    );
    serde_json::from_str::<serde_json::Value>(&out).expect("output is still JSON");

    let yaml = "# admin password: CommentPw123\ndsn: \"pg://h/db?user=u&password=DsnPw98765\"\nargs: \"--client_secret=ClientSecretValue123456\"\n";
    let out = sanitized(&h.stdin("yaml", yaml, &[]));
    assert_redacted(
        &out,
        &["CommentPw123", "DsnPw98765", "ClientSecretValue123456"],
        &["# admin password:", "dsn:", "args:"],
    );

    let env = "JAVA_OPTS=\"-Dpassword=JavaOptsPw1 -Xmx1g\"\n";
    let out = sanitized(&h.stdin("env", env, &[]));
    assert_redacted(&out, &["JavaOptsPw1"], &["JAVA_OPTS=", "-Xmx1g"]);
}

/// A field value the structured pass replaced is not replaced again by the
/// key-value pattern that also matches it: one secret, one token.
#[test]
fn a_replaced_field_value_is_not_replaced_twice() {
    let h = Home::new();
    let out = sanitized(&h.stdin(
        "json",
        r#"{"db_password":"Hunter2Hunter2","note":"password=Hunter2Hunter2"}"#,
        &[],
    ));
    let v: serde_json::Value = serde_json::from_str(&out).expect("output is JSON");
    let field = v["db_password"].as_str().unwrap();
    assert_ne!(field, "Hunter2Hunter2");
    assert_eq!(
        v["note"].as_str().unwrap(),
        format!("password={field}"),
        "both occurrences share one token: {out}"
    );
}

/// Text-shaped detectors run over a parsed file after the structured pass.
/// They must not eat the quotes around a TOML string, nor the `\` of an
/// escaped quote or a closing `}`/`]` that sit right after a password.
#[test]
fn rescanned_structured_output_still_parses() {
    let h = Home::new();
    // A password key whose quoted value also matches the gitleaks
    // `hashicorp-tf-password` rule, whose capture includes the quotes.
    let toml_in = "password = \"rootpasswd12\"\nadministrator_login_password = \"thisIsDog11\"\n";
    let out = sanitized(&h.stdin("toml", toml_in, &[]));
    assert_redacted(&out, &["rootpasswd12", "thisIsDog11"], &["password = \""]);
    let v: toml::Value = toml::from_str(&out).expect("output is still TOML");
    assert_ne!(v["password"].as_str(), Some("rootpasswd12"));

    let json = r#"{"cmd":"run \"password=EscapedPw77\"","flow":"{password=BracedPw88}","list":"[password=ListPw99]","bs":"password=Back\\\\slash11"}"#;
    let out = sanitized(&h.stdin("json", json, &[]));
    assert_redacted(
        &out,
        &["EscapedPw77", "BracedPw88", "ListPw99", "Back"],
        &["password="],
    );
    let v: serde_json::Value = serde_json::from_str(&out).expect("output is still JSON");
    assert!(v["cmd"].as_str().unwrap().ends_with('"'), "{out}");
    assert!(v["flow"].as_str().unwrap().ends_with('}'), "{out}");
    assert!(v["list"].as_str().unwrap().ends_with(']'), "{out}");

    let yaml = "flow: {note: password=FlowPw4455}\nseq: [password=SeqPw66778]\n";
    let out = sanitized(&h.stdin("yaml", yaml, &[]));
    assert_redacted(&out, &["FlowPw4455", "SeqPw66778"], &["flow:", "seq:"]);
    serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&out).expect("output is still YAML");

    // Plain text is unchanged by the quote handling: the value is still
    // replaced, the quotes and the brace stay.
    let out = sanitized(&h.stdin(
        "text",
        "password = \"rootpasswd12\" {password=Pw12345}\n",
        &[],
    ));
    assert_redacted(&out, &["rootpasswd12", "Pw12345"], &["password = \"", "}"]);
}

/// In plain text a password that ends in `}`, `]` or `\` is replaced
/// whole: only structure opened before the key is kept out of the value.
#[test]
fn plain_text_passwords_ending_in_brackets_or_backslash_are_replaced_whole() {
    let h = Home::new();
    let input = "password=Hunter2pw}\npasswd=Hunter3pw]\npwd=P@ssw0rd\\\npassword=xq}\\}\\}\\\n";
    let out = sanitized(&h.stdin("text", input, &[]));
    for line in out.lines() {
        let value = line.split_once('=').unwrap().1;
        assert!(
            !value.ends_with(['}', ']', '\\']),
            "tail of the password survived: {out}"
        );
    }
    assert_redacted(&out, &["Hunter2pw", "Hunter3pw", "P@ssw0rd", "xq}"], &[]);
}

/// A token detector does not replace a value the structured pass already
/// replaced, even under another category: one secret, one token.
#[test]
fn a_token_detector_skips_a_replaced_field_value() {
    let h = Home::new();
    let toml_in = "password = \"rootpasswd12\"\n";
    let out = sanitized(&h.stdin("toml", toml_in, &["--report", "-"]));
    assert!(out.contains("\"profile-field\": 1"), "report: {out}");
    assert!(
        !out.contains("hashicorp_tf_password"),
        "the gitleaks rule re-replaced the field token: {out}"
    );
}

#[test]
fn dry_run_fails_on_an_embedded_password_in_a_parsed_file() {
    let h = Home::new();
    h.write("db.json", r#"{"cmd": "mysql --password=Pa55wordZZ9 -h x"}"#);
    let out = h
        .cmd()
        .arg(h.path("db.json"))
        .args(["--dry-run", "--fail-on-match"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

// ---------------------------------------------------------------------------
// --strict without a profile
// ---------------------------------------------------------------------------

fn assert_strict_failure(o: &Output, names: &str) {
    assert!(!o.status.success(), "--strict must fail: {}", stderr(o));
    assert!(
        stderr(o).contains(names),
        "error names the input: {}",
        stderr(o)
    );
    assert!(!stderr(o).contains(V1), "error must not echo values");
}

#[test]
fn strict_stops_on_broken_yaml_without_a_profile() {
    let h = Home::new();
    h.write(
        "broken.yaml",
        &format!("a:\n  password: {V1}\n  bad: [unclosed\n"),
    );
    let o = h.file("broken.yaml", &["--strict"]);
    assert_strict_failure(&o, "broken.yaml");
    assert!(
        h.out_entries().is_empty(),
        "no output: {:?}",
        h.out_entries()
    );
}

#[test]
fn strict_stops_on_broken_yaml_with_an_app_that_does_not_claim_it() {
    let h = Home::new();
    h.write(
        "broken.yaml",
        &format!("a:\n  password: {V1}\n  bad: [unclosed\n"),
    );
    let o = h.file("broken.yaml", &["--strict", "--app", "kubernetes"]);
    assert_strict_failure(&o, "broken.yaml");
}

#[test]
fn strict_stops_on_broken_json_from_stdin() {
    let h = Home::new();
    let o = h.stdin("json", "{\"a\": ", &["--strict"]);
    assert_strict_failure(&o, "stdin");
    assert!(stdout(&o).is_empty(), "no output: {}", stdout(&o));
}

#[test]
fn strict_accepts_valid_structured_files_without_a_profile() {
    let h = Home::new();
    let out = sanitized(&h.stdin("yaml", "a:\n  b: plain\n", &["--strict"]));
    assert!(out.contains("b: plain"), "{out}");
}

// ---------------------------------------------------------------------------
// Archive entries without a profile
// ---------------------------------------------------------------------------

#[cfg(feature = "archive")]
mod archive {
    use super::*;
    use std::io::Read;

    fn tar_bytes(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            for (name, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_mtime(1_700_000_000);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, *name, data.as_bytes())
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        buf
    }

    fn tar_entries(bytes: &[u8]) -> Vec<(String, String)> {
        let mut archive = tar::Archive::new(bytes);
        archive
            .entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = e.path().unwrap().to_string_lossy().into_owned();
                let mut text = String::new();
                e.read_to_string(&mut text).unwrap();
                (name, text)
            })
            .collect()
    }

    #[test]
    fn archive_entries_get_the_key_name_check_without_a_profile() {
        let h = Home::new();
        let json = format!(r#"{{"token":"{V1}"}}"#);
        let env = format!("API_TOKEN={V2}\n");
        fs::write(
            h.path("bundle.tar"),
            tar_bytes(&[("conf/app.json", &json), ("conf/.env.production", &env)]),
        )
        .unwrap();
        let out = h.file("bundle.tar", &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        let entries = h.out_entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        let tar = fs::read(h.path("out").join(&entries[0])).unwrap();
        let entries = tar_entries(&tar);
        assert_eq!(entries.len(), 2);
        for (name, text) in &entries {
            assert_redacted(text, &[V1, V2], &[]);
            assert!(
                text.contains("token") || text.contains("TOKEN"),
                "{name}: {text}"
            );
        }
    }

    #[test]
    fn archive_entries_keep_key_value_coverage_inside_values_and_comments() {
        let h = Home::new();
        fs::write(
            h.path("bundle.tar"),
            tar_bytes(&[
                ("conf/db.yaml", "# admin password: CommentPw123\nhost: db\n"),
                (
                    "conf/app.json",
                    r#"{"cmd":"mysql --password=Pa55wordZZ9 -h x"}"#,
                ),
            ]),
        )
        .unwrap();
        let out = h.file("bundle.tar", &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        let entries = h.out_entries();
        let tar = fs::read(h.path("out").join(&entries[0])).unwrap();
        let entries = tar_entries(&tar);
        assert_eq!(entries.len(), 2);
        for (_, text) in &entries {
            assert_redacted(text, &["CommentPw123", "Pa55wordZZ9"], &["password"]);
        }
    }

    #[test]
    fn strict_stops_on_a_broken_archive_entry_without_a_profile() {
        let h = Home::new();
        fs::write(
            h.path("bundle.tar"),
            tar_bytes(&[("conf/broken.yaml", "a:\n  bad: [unclosed\n")]),
        )
        .unwrap();
        let out = h.file("bundle.tar", &["--strict"]);
        assert_strict_failure(&out, "conf/broken.yaml");
    }
}

/// A secret found under two labels (the `token` key-name signal and the
/// `api_key=` pattern, in different categories) gets one token.
#[test]
fn one_secret_gets_one_token_across_detectors() {
    let h = Home::new();
    let json = format!(r#"{{"token":"{V1}","cmd":"curl -H api_key={V1} x"}}"#);
    let out = sanitized(&h.stdin("json", &json, &[]));
    let v: serde_json::Value = serde_json::from_str(&out).expect("output is JSON");
    let token = v["token"].as_str().unwrap();
    assert_ne!(token, V1);
    assert_eq!(
        v["cmd"].as_str().unwrap(),
        format!("curl -H api_key={token} x"),
        "{out}"
    );
}
