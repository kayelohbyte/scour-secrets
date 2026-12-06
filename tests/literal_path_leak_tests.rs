//! Processors without span edits (env, ini, key_value, log, command_output)
//! must redact every profile-matched field, however short. Their output used
//! to be discarded in favour of a rescan of the original bytes, which only
//! matched values of four or more characters that are not four-digit
//! numbers, so `PIN=1234` or `DB_PASSWORD=abc` shipped verbatim.
//!
//! Each case runs as a plain file, on stdin and inside a tar archive.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

struct Case {
    name: &'static str,
    file: &'static str,
    /// Stdin format (`-f`) that routes to the same processor.
    stdin_format: &'static str,
    profile: &'static str,
    content: &'static str,
    /// Short values that must not survive.
    secrets: &'static [&'static str],
    /// Text that must survive unchanged.
    kept: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        name: "env",
        file: "app.env",
        stdin_format: "env",
        profile: r#"[{"processor":"env","extensions":[".env"],"fields":[{"pattern":"DB_PASSWORD","category":"custom:password"},{"pattern":"PIN","category":"custom:pin"}]}]"#,
        content: "HOST=db.internal\nDB_PASSWORD=abc\nPIN=1234\n",
        secrets: &["=abc", "=1234"],
        kept: &["HOST=db.internal"],
    },
    Case {
        name: "ini",
        file: "app.ini",
        stdin_format: "ini",
        profile: r#"[{"processor":"ini","extensions":[".ini"],"fields":[{"pattern":"*.password","category":"custom:password"}]}]"#,
        content: "[db]\nhost = db.internal\npassword = xy7\n",
        secrets: &["xy7"],
        kept: &["host = db.internal"],
    },
    Case {
        name: "key_value",
        file: "app.conf",
        stdin_format: "key-value",
        profile: r#"[{"processor":"key_value","extensions":[".conf"],"fields":[{"pattern":"secret","category":"custom:password"}]}]"#,
        content: "host = db.internal\nsecret = 9271\n",
        secrets: &["9271"],
        kept: &["host = db.internal"],
    },
    Case {
        name: "log",
        file: "app.log",
        stdin_format: "log",
        profile: r#"[{"processor":"log","extensions":[".log"],"fields":[{"pattern":"token","category":"custom:token"}]}]"#,
        content: "2026-12-06 INFO {\"user\":\"ok\",\"token\":\"q7z\"}\n",
        secrets: &["q7z"],
        kept: &["2026-12-06 INFO"],
    },
    Case {
        name: "command_output",
        file: "dump.txt",
        stdin_format: "text",
        profile: r#"[{"processor":"command_output","extensions":[".txt"],"fields":[{"pattern":"hostname*","category":"hostname"}]}]"#,
        content: "> hostname\nqz9\n> uname\nLinux\n",
        secrets: &["qz9"],
        kept: &["> hostname\n", "Linux"],
    },
];

fn run(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .current_dir(dir)
        .args(args)
        .args([
            "--profile",
            "profile.json",
            "-s",
            "secrets.json",
            "--no-write-back",
        ])
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env("SCOUR_SECRETS_LOG", "error")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(data) = stdin {
        child.stdin.take().unwrap().write_all(data).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn check(case: &Case, how: &str, text: &str) {
    for s in case.secrets {
        assert!(
            !text.contains(s),
            "{} ({how}) leaked {s:?}:\n{text}",
            case.name
        );
    }
    for k in case.kept {
        assert!(
            text.contains(k),
            "{} ({how}) lost {k:?}:\n{text}",
            case.name
        );
    }
}

fn setup(case: &Case) -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("profile.json"), case.profile).unwrap();
    fs::write(dir.path().join("secrets.json"), "[]").unwrap();
    fs::write(dir.path().join(case.file), case.content).unwrap();
    dir
}

#[test]
fn short_field_values_are_redacted_in_plain_files() {
    for case in CASES {
        let dir = setup(case);
        for strict in [false, true] {
            let mut args = vec![case.file, "-o", "-"];
            if strict {
                args.push("--strict");
            }
            let out = run(dir.path(), &args, None);
            assert!(
                out.status.success(),
                "{}: {}",
                case.name,
                String::from_utf8_lossy(&out.stderr)
            );
            check(
                case,
                if strict { "file, strict" } else { "file" },
                &String::from_utf8_lossy(&out.stdout),
            );
        }
    }
}

#[test]
fn short_field_values_are_redacted_on_stdin() {
    for case in CASES {
        // command_output has no stdin format of its own.
        if case.stdin_format == "text" {
            continue;
        }
        let dir = setup(case);
        let out = run(
            dir.path(),
            &["-", "-f", case.stdin_format, "-o", "-"],
            Some(case.content.as_bytes()),
        );
        assert!(
            out.status.success(),
            "{}: {}",
            case.name,
            String::from_utf8_lossy(&out.stderr)
        );
        check(case, "stdin", &String::from_utf8_lossy(&out.stdout));
    }
}

#[cfg(feature = "archive")]
#[test]
fn short_field_values_are_redacted_in_archives() {
    for case in CASES {
        let dir = setup(case);
        let tar_path = dir.path().join("bundle.tar");
        {
            let mut b = tar::Builder::new(fs::File::create(&tar_path).unwrap());
            b.append_path_with_name(dir.path().join(case.file), case.file)
                .unwrap();
            b.finish().unwrap();
        }
        let out = run(dir.path(), &["bundle.tar", "-o", "clean.tar"], None);
        assert!(
            out.status.success(),
            "{}: {}",
            case.name,
            String::from_utf8_lossy(&out.stderr)
        );
        let mut archive = tar::Archive::new(fs::File::open(dir.path().join("clean.tar")).unwrap());
        let mut text = String::new();
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            std::io::Read::read_to_string(&mut e, &mut text).unwrap();
        }
        check(case, "archive", &text);
    }
}

/// The reviewer's example: a four-digit `smtp_password` in a GitLab
/// `gitlab.rb` under the built-in app bundle, with and without `--strict`.
#[test]
fn gitlab_rb_four_digit_password_is_redacted() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("gitlab.rb"),
        "external_url 'https://gitlab.example.com'\ngitlab_rails['smtp_password'] = \"9271\"\n",
    )
    .unwrap();
    for strict in [false, true] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
        cmd.current_dir(dir.path())
            .args(["gitlab.rb", "--app", "gitlab", "--no-write-back", "-o", "-"])
            .env("SCOUR_SECRETS_NO_SETTINGS", "1")
            .env("SCOUR_SECRETS_LOG", "error")
            .env("XDG_CONFIG_HOME", dir.path().join("cfg"))
            .env("HOME", dir.path());
        if strict {
            cmd.arg("--strict");
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("gitlab_rails['smtp_password'] = \""),
            "{stdout}"
        );
        assert!(
            !stdout.contains("9271"),
            "strict={strict} leaked:\n{stdout}"
        );
    }
}
