//! Built-in detector packs (private keys, gitleaks import) and the scanner
//! semantics they rely on: keyword gates, first-matching capture group,
//! secrets inside another match's context, and chunk-boundary carry for
//! capture patterns.

use scour_secrets::builtin_rules::{builtin_detector_entries, private_key_entries};
use scour_secrets::category::Category;
use scour_secrets::generator::HmacGenerator;
use scour_secrets::scanner::{ScanConfig, ScanPattern, StreamScanner};
use scour_secrets::secrets::entries_to_patterns;
use scour_secrets::store::MappingStore;
use std::sync::Arc;

fn scanner(patterns: Vec<ScanPattern>, config: ScanConfig) -> StreamScanner {
    let store = Arc::new(MappingStore::new(
        Arc::new(HmacGenerator::new([7u8; 32])),
        None,
    ));
    StreamScanner::new(patterns, store, config).unwrap()
}

fn scan(patterns: Vec<ScanPattern>, config: ScanConfig, input: &str) -> String {
    let (out, _) = scanner(patterns, config)
        .scan_bytes(input.as_bytes())
        .unwrap();
    String::from_utf8(out).unwrap()
}

fn pack(entries: &[scour_secrets::SecretEntry]) -> Vec<ScanPattern> {
    let (patterns, errors) = entries_to_patterns(entries);
    assert!(errors.is_empty());
    patterns
}

/// Deterministic pseudo-base64 body: `lines` lines of `width` chars.
fn key_body(lines: usize, width: usize, sep: &str) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut x: u32 = 0x9e37_79b9;
    (0..lines)
        .map(|_| {
            (0..width)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    B64[(x % 64) as usize] as char
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(sep)
}

fn assert_no_body_line_leaks(out: &str, body: &str, sep: &str) {
    for line in body.split(sep) {
        assert!(
            !out.contains(line),
            "key material leaked: {line}\n--- output ---\n{out}"
        );
    }
}

// ---------------------------------------------------------------------------
// Private keys
// ---------------------------------------------------------------------------

#[test]
fn private_key_body_redacted_for_every_key_type() {
    for kind in [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ] {
        let body = key_body(12, 64, "\n");
        let input =
            format!("before\n-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\nafter\n");
        let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
        assert_no_body_line_leaks(&out, &body, "\n");
        assert!(
            out.contains(&format!("-----BEGIN {kind}-----")),
            "{kind}: header kept"
        );
        assert!(
            out.contains(&format!("-----END {kind}-----")),
            "{kind}: footer kept"
        );
        assert!(
            out.starts_with("before\n") && out.ends_with("after\n"),
            "{kind}: context kept"
        );
    }
}

#[test]
fn encrypted_pem_with_armor_headers_is_redacted() {
    let body = key_body(10, 64, "\n");
    let input = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,3F17F5316E2BAC89\n\n{body}\n-----END RSA PRIVATE KEY-----\n"
    );
    let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
    assert_no_body_line_leaks(&out, &body, "\n");
}

#[test]
fn json_escaped_key_is_redacted_and_json_stays_intact() {
    let body = key_body(8, 64, "\\n");
    let input = format!(
        "{{\"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----\\n\", \"client_email\": \"svc\"}}"
    );
    let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
    assert_no_body_line_leaks(&out, &body, "\\n");
    assert!(out.ends_with("-----END PRIVATE KEY-----\\n\", \"client_email\": \"svc\"}"));
}

#[test]
fn truncated_key_is_redacted_without_eating_the_next_log_line() {
    let body = key_body(4, 64, "\n");
    let input = format!(
        "ERROR bad key: -----BEGIN EC PRIVATE KEY-----\n{body}\n2026-06-01 12:00:02,118 INFO retrying\n"
    );
    let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
    assert_no_body_line_leaks(&out, &body, "\n");
    assert!(
        out.ends_with("\n2026-06-01 12:00:02,118 INFO retrying\n"),
        "{out}"
    );
}

#[test]
fn truncated_key_does_not_bridge_to_a_later_footer() {
    // A cut-off key, a log line, then an unrelated placeholder block: the
    // complete-block rule must not span from the first header to the last
    // footer and swallow the log line between them.
    let body = key_body(3, 64, "\n");
    let input = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{body}\n2026-06-01 INFO next line ok\n-----BEGIN PRIVATE KEY-----\nanything\n-----END PRIVATE KEY-----\n"
    );
    let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
    assert_no_body_line_leaks(&out, &body, "\n");
    assert!(out.contains("\n2026-06-01 INFO next line ok\n-----BEGIN PRIVATE KEY-----\nanything\n"));
}

#[test]
fn placeholder_bodies_pass_through() {
    for input in [
        "-----BEGIN PRIVATE KEY-----\nanything\n-----END PRIVATE KEY-----\n",
        "-----BEGIN OPENSSH PRIVATE KEY----------END OPENSSH PRIVATE KEY-----\n",
        "paste it between -----BEGIN RSA PRIVATE KEY----- and -----END RSA PRIVATE KEY----- lines\n",
    ] {
        assert_eq!(scan(pack(&private_key_entries()), ScanConfig::default(), input), input);
    }
}

#[test]
fn flattened_single_line_key_is_redacted() {
    let body = key_body(3, 64, " ");
    let input =
        format!("SSH_KEY=-----BEGIN EC PRIVATE KEY----- {body} -----END EC PRIVATE KEY-----\n");
    let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
    assert_no_body_line_leaks(&out, &body, " ");
}

#[test]
fn putty_private_lines_are_redacted() {
    let body = key_body(6, 64, "\n");
    let input = format!(
        "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\nPublic-Lines: 1\nAAAAB3NzaC1yc2E\nPrivate-Lines: 6\n{body}\nPrivate-MAC: 7d0f3d2f8a\n"
    );
    let out = scan(pack(&private_key_entries()), ScanConfig::default(), &input);
    assert_no_body_line_leaks(&out, &body, "\n");
    assert!(out.ends_with("\nPrivate-MAC: 7d0f3d2f8a\n"), "{out}");
}

/// Keys larger than the chunk overlap (but, as with the default 1 MiB chunk,
/// smaller than a chunk), at many alignments: the truncated-key rule carries
/// a body that runs off the window edge into the next window instead of
/// committing half of it.
#[test]
fn large_key_never_leaks_across_chunk_boundaries() {
    let body = key_body(40, 64, "\n"); // ~2.6 KiB > overlap
    for pad in (0..4200).step_by(97) {
        for (chunk, overlap) in [(3072, 512), (4096, 1024), (8192, 1024)] {
            let input = format!(
                "{}\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\ntrailer\n",
                "x".repeat(pad)
            );
            let out = scan(
                pack(&private_key_entries()),
                ScanConfig::new(chunk, overlap),
                &input,
            );
            assert_no_body_line_leaks(&out, &body, "\n");
        }
    }
}

// ---------------------------------------------------------------------------
// Imported gitleaks rules
// ---------------------------------------------------------------------------

#[test]
fn shopify_and_databricks_tokens_are_redacted() {
    let shop = format!("shpat_{}", "0123456789abcdef".repeat(2));
    let dapi = format!("dapi{}", "fedcba9876543210".repeat(2));
    let input = format!("shop token {shop}\nDATABRICKS_TOKEN={dapi}\n");
    let out = scan(
        pack(&builtin_detector_entries()),
        ScanConfig::default(),
        &input,
    );
    assert!(!out.contains(&shop) && !out.contains(&dapi), "{out}");
}

#[test]
fn keyword_gated_rule_needs_its_keyword() {
    // sourcegraph-access-token has a bare 40-hex alternative; without the
    // keyword gate every git SHA in a log would be redacted.
    let sha = "4af6661d9e0b8f2c31a57e2f8a9b0c1d2e3f4a5b";
    let plain = format!("commit {sha} (HEAD -> main)\n");
    let out = scan(
        pack(&builtin_detector_entries()),
        ScanConfig::default(),
        &plain,
    );
    assert_eq!(out, plain, "git SHA must pass through");
}

// ---------------------------------------------------------------------------
// Scanner semantics the packs rely on
// ---------------------------------------------------------------------------

fn token_pattern(regex: &str, label: &str) -> ScanPattern {
    ScanPattern::from_regex(regex, Category::AuthToken, label).unwrap()
}

#[test]
fn keyword_gate_is_case_insensitive_and_window_scoped() {
    let p = token_pattern(r"\b([a-f0-9]{32})\b", "acme").with_keywords(["acme"]);
    let secret = "0123456789abcdef0123456789abcdef";
    let without = format!("value {secret}\n");
    assert_eq!(
        scan(vec![p.clone()], ScanConfig::default(), &without),
        without
    );
    let with = format!("ACME value {secret}\n");
    assert!(!scan(vec![p], ScanConfig::default(), &with).contains(secret));
}

#[test]
fn first_matching_group_is_redacted_when_group_one_is_untaken() {
    let p = token_pattern(r"key=([a-z0-9]{12})|token:([a-z0-9]{12})", "alt");
    let out = scan(vec![p], ScanConfig::default(), "token:abcdef123456 end\n");
    assert!(
        out.starts_with("token:") && !out.contains("abcdef123456"),
        "{out}"
    );
    assert!(out.ends_with(" end\n"));
}

#[test]
fn secret_inside_another_matches_context_is_redacted() {
    // A wide context pattern (the secret is only its group) must not shadow
    // a different secret sitting inside that context.
    let wide = token_pattern(r"(?s)BEGIN.*?user=([a-z]{10})", "wide");
    let inner = token_pattern(r"\bghp_[A-Za-z0-9]{36}\b", "gh");
    let gh = format!("ghp_{}", "a1B2c3D4e5".repeat(4).get(..36).unwrap());
    let input = format!("BEGIN header {gh} middle user=abcdefghij end\n");
    let out = scan(vec![wide, inner], ScanConfig::default(), &input);
    assert!(!out.contains(&gh), "inner secret leaked: {out}");
    assert!(!out.contains("abcdefghij"), "group secret leaked: {out}");
    assert!(
        out.starts_with("BEGIN header ") && out.ends_with(" end\n"),
        "{out}"
    );
}

/// A capture pattern whose context starts before the commit point and whose
/// secret lies after it must be carried whole: committing the context alone
/// strands the secret in a window where the pattern can no longer match.
#[test]
fn capture_context_is_never_split_from_its_secret_across_chunks() {
    let p = token_pattern(r"acmeToken\s*=\s*'([a-z0-9]{16})'", "acme");
    let secret = "keqdp83keh5knoul";
    for pad in 0..300 {
        let input = format!(
            "{}\nacmeToken = '{secret}'\n{}",
            "y".repeat(pad),
            "z".repeat(64)
        );
        let out = scan(vec![p.clone()], ScanConfig::new(128, 48), &input);
        assert!(!out.contains(secret), "pad={pad}: {out}");
    }
}
