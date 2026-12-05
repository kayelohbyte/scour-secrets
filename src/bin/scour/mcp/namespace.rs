//! Namespace resolution for multi-tenant deployments.
//!
//! ```text
//! $SCOUR_SECRETS_SECRETS_DIR/
//!   {namespace}/
//!     secrets.yaml        (or .json / .toml / .yaml.enc / .json.enc / .toml.enc)
//!     profile.yaml        (optional; or profile.json)
//!     settings.yaml       (optional per-namespace flag defaults)
//!     .password           (required when the secrets file is encrypted; 0600 or 0400)
//! ```

use super::config::Config;
use super::guards::is_safe_name;
use super::runner::Password;
use serde_json::Value;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// A resolved namespace.
pub(crate) struct Namespace {
    pub(crate) secrets_file: PathBuf,
    pub(crate) profile_file: Option<PathBuf>,
    /// Present exactly when the secrets file is encrypted.
    pub(crate) password: Option<Password>,
    pub(crate) settings: Settings,
}

/// Per-namespace behaviour defaults from `settings.yaml`. Each field is read
/// on its own and ignored when missing or mistyped, so one bad key does not
/// discard the rest (an unparseable file is ignored entirely, matching the
/// CLI's config loader).
#[derive(Default)]
pub(crate) struct Settings {
    pub(crate) app: Vec<String>,
    pub(crate) allow: Vec<String>,
    pub(crate) exclude_path: Vec<String>,
    pub(crate) include_path: Vec<String>,
    pub(crate) context_keywords: Vec<String>,
    pub(crate) fail_on_match: bool,
    pub(crate) strict: bool,
    pub(crate) no_field_signal: bool,
    pub(crate) force_text: bool,
    pub(crate) include_binary: bool,
    pub(crate) hidden: bool,
    pub(crate) context_keywords_replace: bool,
    pub(crate) context_case_sensitive: bool,
    pub(crate) extract_context: bool,
    pub(crate) threads: Option<u64>,
    pub(crate) entropy_threshold: Option<f64>,
    pub(crate) max_archive_depth: Option<u64>,
    pub(crate) context_lines: Option<u64>,
    pub(crate) max_context_matches: Option<u64>,
}

impl Settings {
    fn from_value(v: &Value) -> Self {
        let list = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let flag = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        let uint = |k: &str| v.get(k).and_then(Value::as_u64);
        Self {
            app: list("app"),
            allow: list("allow"),
            exclude_path: list("exclude_path"),
            include_path: list("include_path"),
            context_keywords: list("context_keywords"),
            fail_on_match: flag("fail_on_match"),
            strict: flag("strict"),
            no_field_signal: flag("no_field_signal"),
            force_text: flag("force_text"),
            include_binary: flag("include_binary"),
            hidden: flag("hidden"),
            context_keywords_replace: flag("context_keywords_replace"),
            context_case_sensitive: flag("context_case_sensitive"),
            extract_context: flag("extract_context"),
            threads: uint("threads"),
            entropy_threshold: v.get("entropy_threshold").and_then(Value::as_f64),
            max_archive_depth: uint("max_archive_depth"),
            context_lines: uint("context_lines"),
            max_context_matches: uint("max_context_matches"),
        }
    }

    /// Append the equivalent CLI flags. They go before the per-call flags so
    /// the call's own values win (clap keeps the last occurrence); list flags
    /// are additive. Values that could be read as a flag, or app names that
    /// fail validation, are skipped. `max_archive_depth` is not emitted here:
    /// callers fold it into the one `--max-archive-depth` they pass.
    pub(crate) fn push_args(&self, args: &mut Vec<String>) {
        for v in self.app.iter().filter(|v| is_safe_name(v)) {
            args.extend(["--app".into(), v.clone()]);
        }
        let lists = [
            ("--allow", &self.allow),
            ("--exclude-path", &self.exclude_path),
            ("--include-path", &self.include_path),
            ("--context-keywords", &self.context_keywords),
        ];
        for (flag, values) in lists {
            for v in values.iter().filter(|v| !v.starts_with('-')) {
                args.extend([flag.to_string(), v.clone()]);
            }
        }
        let flags = [
            (self.fail_on_match, "--fail-on-match"),
            (self.strict, "--strict"),
            (self.no_field_signal, "--no-field-signal"),
            (self.force_text, "--force-text"),
            (self.include_binary, "--include-binary"),
            (self.hidden, "--hidden"),
            (self.context_keywords_replace, "--context-keywords-replace"),
            (self.context_case_sensitive, "--context-case-sensitive"),
            (self.extract_context, "--extract-context"),
        ];
        for (on, flag) in flags {
            if on {
                args.push(flag.into());
            }
        }
        let numbers = [
            ("--threads", self.threads),
            ("--context-lines", self.context_lines),
            ("--max-context-matches", self.max_context_matches),
        ];
        for (flag, n) in numbers {
            if let Some(n) = n {
                args.extend([flag.to_string(), n.to_string()]);
            }
        }
        if let Some(t) = self.entropy_threshold.filter(|t| t.is_finite()) {
            args.extend(["--entropy-threshold".into(), t.to_string()]);
        }
    }
}

const SECRETS_CANDIDATES: [(&str, bool); 6] = [
    ("secrets.yaml.enc", true),
    ("secrets.json.enc", true),
    ("secrets.toml.enc", true),
    ("secrets.yaml", false),
    ("secrets.json", false),
    ("secrets.toml", false),
];

/// Resolve `namespace` under `SCOUR_SECRETS_SECRETS_DIR`.
///
/// # Errors
///
/// Invalid names, an unset secrets dir, a missing secrets file, and a
/// missing, empty or loosely-permissioned `.password` for an encrypted file.
pub(crate) fn resolve(cfg: &Config, namespace: &str) -> Result<Namespace, String> {
    if !is_safe_name(namespace) {
        return Err(format!(
            "Invalid namespace '{namespace}': only alphanumeric characters, hyphens, and underscores are allowed"
        ));
    }
    let Some(base) = cfg.secrets_dir_resolved.as_ref() else {
        return Err(
            "SCOUR_SECRETS_SECRETS_DIR is not set; cannot resolve namespace. \
             Set this environment variable to the directory containing per-namespace secret files."
                .into(),
        );
    };
    let dir = base.join(namespace);

    let (secrets_file, encrypted) = SECRETS_CANDIDATES
        .iter()
        .map(|(name, enc)| (dir.join(name), *enc))
        .find(|(p, _)| p.exists())
        .ok_or_else(|| {
            format!(
                "No secrets file found for namespace '{namespace}' in {}. \
                 Expected one of: secrets.yaml[.enc], secrets.json[.enc], secrets.toml[.enc]",
                dir.display()
            )
        })?;

    let profile_file = ["profile.yaml", "profile.json"]
        .iter()
        .map(|n| dir.join(n))
        .find(|p| p.exists());

    let password = if encrypted {
        Some(read_password(&dir, namespace)?)
    } else {
        None
    };

    let settings = std::fs::read_to_string(dir.join("settings.yaml"))
        .ok()
        .and_then(|raw| serde_yaml_ng::from_str::<Value>(&raw).ok())
        .map(|v| Settings::from_value(&v))
        .unwrap_or_default();

    Ok(Namespace {
        secrets_file,
        profile_file,
        password,
        settings,
    })
}

fn read_password(dir: &std::path::Path, namespace: &str) -> Result<Password, String> {
    let path = dir.join(".password");
    let meta = std::fs::metadata(&path).map_err(|_| {
        format!(
            "Secrets file for namespace '{namespace}' is encrypted but no .password file found at {}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = meta.permissions().mode() & 0o777;
        if perms != 0o600 && perms != 0o400 {
            return Err(format!(
                ".password file for namespace '{namespace}' has insecure permissions ({perms:o}); must be 0600 or 0400"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let raw =
        Zeroizing::new(std::fs::read_to_string(&path).map_err(|e| {
            format!(".password file for namespace '{namespace}' is unreadable: {e}")
        })?);
    let pw = Zeroizing::new(raw.trim().to_string());
    if pw.is_empty() {
        return Err(format!(
            ".password file for namespace '{namespace}' is empty"
        ));
    }
    Ok(pw)
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[test]
    fn settings_skip_mistyped_and_flag_like_values() {
        let v: serde_json::Value = serde_yaml_ng::from_str(
            "app: [gitlab, '../x']\nallow: ['ok', '--evil']\nstrict: true\nthreads: 'many'\ncontext_lines: 3\n",
        )
        .unwrap();
        let s = Settings::from_value(&v);
        let mut args = Vec::new();
        s.push_args(&mut args);
        assert_eq!(
            args,
            [
                "--app",
                "gitlab",
                "--allow",
                "ok",
                "--strict",
                "--context-lines",
                "3"
            ]
        );
    }
}
