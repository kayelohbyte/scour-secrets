//! Built-in detector packs.
//!
//! These rules ship inside the binary and are loaded wherever the built-in
//! baseline is (plain runs and `--app` runs; `--no-baseline` opts out). They
//! are kept out of the user-editable default secrets file on purpose: that
//! file is written once on first run, so rules placed there never reach
//! existing installs. A detector fix here takes effect on upgrade.
//!
//! - [`private_key_entries`]: whole PEM / PGP / OpenSSH / PuTTY private-key
//!   bodies.
//! - [`gitleaks_entries`]: the gitleaks default ruleset (MIT), converted by
//!   `scripts/import_gitleaks.py`. See `THIRD_PARTY_NOTICES.md`.

use crate::secrets::{parse_secrets, SecretEntry, SecretsFormat};
use std::sync::OnceLock;

/// Generated gitleaks pack (see `scripts/import_gitleaks.py`).
const GITLEAKS_YAML: &str = include_str!("builtin_rules/gitleaks.yaml");

/// `-----BEGIN … PRIVATE KEY-----` armor line for any key type: PKCS#1 (`RSA`,
/// `DSA`, `EC`), PKCS#8 (bare and `ENCRYPTED`), `OPENSSH`, PGP (`… KEY
/// BLOCK`), and the four-dash SSH2 (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY
/// ----`) form.
const PEM_HEADER: &str = r"-{4,5} ?BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)? ?-{4,5}";
/// Matching `-----END … PRIVATE KEY-----` line.
const PEM_FOOTER: &str = r"-{4,5} ?END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)? ?-{4,5}";
/// A body line break: a real newline, or the `\n` / `\r\n` escape a key has
/// inside a JSON or env-file string, plus any indentation that follows.
const PEM_SEP: &str = r"(?:\r?\n|\\r\\n|\\n)[ \t]*";
/// RFC 1421 / OpenPGP armor header (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: …`,
/// `Version: …`, `Comment: …`).
const PEM_ARMOR_HEADER: &str = r"[A-Za-z][A-Za-z0-9-]*:[^\r\n\\]*";

/// Private-key detectors.
///
/// Capture group 1 is the key body only, so the `BEGIN`/`END` lines — which
/// say what kind of key was there, not what it is — are kept for
/// troubleshooting while every byte of key material is redacted.
///
/// - `private_key` (complete block): header, then a body of base64,
///   whitespace (newlines raw or `\n`-escaped, or the spaces of a flattened
///   one-line key) and armor-header lines, then the footer. The bare body
///   admits no `-`, so a truncated key followed by ordinary log lines
///   (`2026-01-01 INFO …`) or by another key's armor cannot be bridged to a
///   later footer.
/// - `private_key` (truncated block): header followed by whole lines of
///   base64 / armor headers, for a key cut off before its footer (a truncated
///   log line, a body larger than the chunk overlap). Every captured line must
///   end at a line break or at the end of the scanned window — so the next
///   log line (`2026-01-01 …`) is never half-eaten, while a body that runs
///   off the window edge is carried into the next window whole. It also covers bodies
///   the complete-block rule rejects (an armor `Comment:` with quotes). The
///   first base64 line must be ≥16 chars, so placeholder bodies
///   (`-----BEGIN PRIVATE KEY-----\nanything`) pass through.
/// - `putty_private_key`: the `Private-Lines:` section of a `.ppk` file.
///
/// At equal start the longer match wins, so a complete block always takes
/// the complete-block rule.
#[must_use]
pub fn private_key_entries() -> Vec<SecretEntry> {
    let block = format!(
        r"(?i-u){PEM_HEADER}((?:[A-Za-z0-9+/=\s\\]|{PEM_ARMOR_HEADER}){{40,}}?){PEM_FOOTER}"
    );
    let truncated = format!(
        r"(?i-u){PEM_HEADER}((?:{PEM_SEP}(?:{PEM_ARMOR_HEADER})?)*{PEM_SEP}[A-Za-z0-9+/=]{{16,}}(?:{PEM_SEP}(?:{PEM_ARMOR_HEADER}|[A-Za-z0-9+/=]+)?)*)(?:{PEM_SEP}|\\?\r?\z)"
    );
    let putty = r"(?m-u)^Private-Lines:[ \t]*\d+[ \t]*\r?\n((?:[A-Za-z0-9+/=]+\r?\n)*[A-Za-z0-9+/=]+)(?:\r?\n|$)";
    vec![
        SecretEntry::new(block, "regex", "auth_token").with_label("private_key"),
        SecretEntry::new(truncated, "regex", "auth_token").with_label("private_key"),
        SecretEntry::new(putty, "regex", "auth_token").with_label("putty_private_key"),
    ]
}

/// The imported gitleaks ruleset (218 rules; see the header of
/// `src/builtin_rules/gitleaks.yaml` for what was skipped and why).
///
/// # Panics
///
/// Never in a released build: the embedded YAML is generated, and the
/// `gitleaks_pack_parses_and_compiles` test fails if it stops parsing.
#[must_use]
pub fn gitleaks_entries() -> Vec<SecretEntry> {
    static PARSED: OnceLock<Vec<SecretEntry>> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            parse_secrets(GITLEAKS_YAML.as_bytes(), Some(SecretsFormat::Yaml))
                .expect("embedded gitleaks pack must parse")
        })
        .clone()
}

/// Every built-in detector pack, in load order.
#[must_use]
pub fn builtin_detector_entries() -> Vec<SecretEntry> {
    let mut entries = private_key_entries();
    entries.extend(gitleaks_entries());
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::entries_to_patterns;

    #[test]
    fn gitleaks_pack_parses_and_compiles() {
        let entries = gitleaks_entries();
        assert!(
            entries.len() > 200,
            "gitleaks pack shrank: {}",
            entries.len()
        );
        let (patterns, errors) = entries_to_patterns(&entries);
        let errors: Vec<String> = errors
            .iter()
            .map(|(i, e)| format!("{}: {e}", entries[*i].label.as_deref().unwrap_or("?")))
            .collect();
        assert!(
            errors.is_empty(),
            "uncompilable rules:\n{}",
            errors.join("\n")
        );
        assert_eq!(patterns.len(), entries.len());
    }

    #[test]
    fn private_key_patterns_compile() {
        let (patterns, errors) = entries_to_patterns(&private_key_entries());
        assert!(
            errors.is_empty(),
            "{:?}",
            errors.iter().map(|e| e.1.to_string()).collect::<Vec<_>>()
        );
        assert_eq!(patterns.len(), 3);
    }
}
