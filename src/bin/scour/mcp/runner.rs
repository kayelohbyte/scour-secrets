//! Running one CLI invocation per tool call.
//!
//! Each call re-executes this binary in a child process rather than running
//! the pipeline on the server's own threads. The child can be killed when it
//! overruns the timeout (a thread cannot), its memory — which held the
//! caller's secrets — is returned to the OS when it exits, and the CLI's
//! process-wide state (signal handlers, logging, stdin) never has to be
//! shared between concurrent calls.
//!
//! Sensitive data never travels in argv (visible to every user in `ps`):
//! content and test values go through the stdin pipe, passwords and seeds
//! through the child's environment.

use super::config::Config;
use std::collections::BTreeMap;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

/// Non-secret runtime variables forwarded to the child when present.
const ENV_ALLOWLIST: [&str; 13] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "SystemRoot",
    "USERPROFILE",
];

/// Child environment: the allowlisted runtime variables plus every
/// `SCOUR_SECRETS_*` variable, with `SCOUR_SECRETS_LOG` forced to `error` so a
/// chatty parent setting cannot reach the child. Everything else — which may
/// hold `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, `GITHUB_TOKEN` — is dropped.
pub(crate) fn scrub_env(
    parent: impl IntoIterator<Item = (String, String)>,
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = parent
        .into_iter()
        .filter(|(k, _)| ENV_ALLOWLIST.contains(&k.as_str()) || k.starts_with("SCOUR_SECRETS_"))
        .collect();
    out.insert("SCOUR_SECRETS_LOG".into(), "error".into());
    out
}

/// One finished CLI run.
pub(crate) struct RunResult {
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) code: i32,
}

impl RunResult {
    /// A short stderr excerpt for error messages, capped at 200 characters
    /// so an unexpectedly verbose child cannot flood the caller.
    pub(crate) fn stderr_excerpt(&self) -> String {
        let raw = self.stderr.trim();
        let mut chars = raw.chars();
        let head: String = chars.by_ref().take(200).collect();
        if chars.next().is_some() {
            format!("{head}…")
        } else {
            head
        }
    }

    /// `Err` with the standard message unless the run exited 0.
    pub(crate) fn ok(self) -> Result<Self, String> {
        if self.code == 0 {
            Ok(self)
        } else {
            Err(self.failure())
        }
    }

    /// The standard failure message.
    pub(crate) fn failure(&self) -> String {
        format!(
            "scour-secrets exited with code {}: {}",
            self.code,
            self.stderr_excerpt()
        )
    }
}

/// A password or seed handed to the child as `SCOUR_SECRETS_PASSWORD`.
pub(crate) type Password = Zeroizing<String>;

/// Run `scour-secrets <args>` with `stdin_data` piped in (or stdin closed).
///
/// # Errors
///
/// Spawn failures and timeouts. A non-zero exit is not an error here; the
/// caller decides (several tools treat specific codes as results).
pub(crate) async fn run_cli(
    cfg: &Config,
    args: &[String],
    stdin_data: Option<&[u8]>,
    password: Option<&Password>,
) -> Result<RunResult, String> {
    let mut cmd = tokio::process::Command::new(&cfg.bin);
    cmd.args(args)
        .env_clear()
        .envs(scrub_env(std::env::vars()))
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(pw) = password {
        cmd.env("SCOUR_SECRETS_PASSWORD", pw.as_str());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to start scour-secrets: {e}"))?;

    // Feed stdin concurrently with draining stdout/stderr: writing it all
    // first would deadlock once the child blocks on a full output pipe.
    let writer = match (stdin_data, child.stdin.take()) {
        (Some(data), Some(mut stdin)) => {
            let data = Zeroizing::new(data.to_vec());
            Some(tokio::spawn(async move {
                // A child that exits early closes the pipe; its exit status
                // carries the real error.
                let _ = stdin.write_all(&data).await;
                let _ = stdin.shutdown().await;
            }))
        }
        _ => None,
    };

    let output = tokio::time::timeout(cfg.timeout, child.wait_with_output()).await;
    if let Some(w) = writer {
        w.abort();
    }
    let output = match output {
        Ok(out) => out.map_err(|e| format!("scour-secrets failed: {e}"))?,
        // Dropping the future drops the child, and kill_on_drop kills it.
        Err(_) => {
            return Err(format!(
                "scour-secrets subprocess timed out after {}s",
                cfg.timeout.as_secs_f64()
            ))
        }
    };
    Ok(RunResult {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        code: output.status.code().unwrap_or(-1),
    })
}

/// Encode test values for the CLI's stdin line protocol (`test-pattern` and
/// `test-allow` read one value per line). A value with a newline would split
/// into several, and the CLI drops empty lines, so both are rejected.
pub(crate) fn encode_stdin_values(values: &[String]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    for v in values {
        if v.is_empty() {
            return Err("test values must not be empty".into());
        }
        if v.contains('\n') || v.contains('\r') {
            return Err(
                "test values must not contain newlines (values are passed one per line)".into(),
            );
        }
        out.extend_from_slice(v.as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_env_drops_secrets_and_forces_log_level() {
        let parent = [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/u"),
            ("LANG", "en_US.UTF-8"),
            ("AWS_SECRET_ACCESS_KEY", "LEAKED"),
            ("DATABASE_URL", "postgres://leak"),
            ("GITHUB_TOKEN", "ghp_leak"),
            ("SCOUR_SECRETS_SECRETS_DIR", "/var/sanitize"),
            ("SCOUR_SECRETS_LOG", "debug"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let out = scrub_env(parent);
        for leaked in ["AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "GITHUB_TOKEN"] {
            assert!(!out.contains_key(leaked), "{leaked} must be dropped");
        }
        assert_eq!(out["PATH"], "/usr/bin");
        assert_eq!(out["HOME"], "/home/u");
        assert_eq!(out["SCOUR_SECRETS_SECRETS_DIR"], "/var/sanitize");
        assert_eq!(out["SCOUR_SECRETS_LOG"], "error");
    }

    #[test]
    fn stdin_values_reject_empty_and_newlines() {
        assert_eq!(
            encode_stdin_values(&["a".into(), "b".into()])
                .unwrap()
                .as_slice(),
            b"a\nb\n"
        );
        assert!(encode_stdin_values(&[String::new()]).is_err());
        assert!(encode_stdin_values(&["x\ny".into()]).is_err());
        assert!(encode_stdin_values(&["x\ry".into()]).is_err());
    }

    #[test]
    fn stderr_excerpt_is_capped() {
        let r = RunResult {
            stdout: String::new(),
            stderr: "e".repeat(500),
            code: 1,
        };
        assert_eq!(r.stderr_excerpt().chars().count(), 201);
    }
}
