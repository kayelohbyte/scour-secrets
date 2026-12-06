//! Unit tests for the streaming scanner.

use super::*;
use crate::category::Category;
use crate::generator::HmacGenerator;

/// Helper: build a scanner with given patterns and small chunk config.
fn test_scanner(patterns: Vec<ScanPattern>) -> StreamScanner {
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    StreamScanner::new(
        patterns,
        store,
        ScanConfig {
            chunk_size: 64,
            overlap_size: 16,
        },
    )
    .unwrap()
}

#[test]
fn debug_never_prints_literal_secret() {
    // Regression: ScanPattern's Debug used to print the raw literal (and
    // the regex source built from it), so `{:?}` on any pattern-holding
    // type dumped the secret.
    let secret = "sk-proj-Xy12345secretXYZ";
    let p = ScanPattern::from_literal(secret, Category::AuthToken, "lit").unwrap();
    let dbg = format!("{p:?}");
    assert!(!dbg.contains(secret), "Debug leaked the literal: {dbg}");
    assert!(dbg.contains("redacted"), "expected redaction marker: {dbg}");

    // Regex-kind patterns keep their (authored, non-secret) source text.
    let r = ScanPattern::from_regex(r"\bAKIA[0-9A-Z]{16}\b", Category::AuthToken, "akia").unwrap();
    let dbg = format!("{r:?}");
    assert!(
        dbg.contains("AKIA"),
        "regex source should stay visible: {dbg}"
    );
}

/// Helper: email pattern.
fn email_pattern() -> ScanPattern {
    ScanPattern::from_regex(
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        Category::Email,
        "email",
    )
    .unwrap()
}

/// Helper: IPv4 pattern.
fn ipv4_pattern() -> ScanPattern {
    ScanPattern::from_regex(
        r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        Category::IpV4,
        "ipv4",
    )
    .unwrap()
}

// ---- Pattern-count caps (F-05) ----

#[test]
fn pattern_cap_applies_to_regex_patterns_only() {
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let config = ScanConfig {
        chunk_size: 64,
        overlap_size: 16,
    };

    // Literals far beyond `max_patterns` must compile: they are matched
    // by Aho-Corasick, not the RegexSet the cap protects. A profile pass
    // over a large input legitimately discovers tens of thousands.
    let mut patterns: Vec<ScanPattern> = (0..20)
        .map(|i| {
            ScanPattern::from_literal(&format!("discovered-value-{i}"), Category::AuthToken, "lit")
                .unwrap()
        })
        .collect();
    patterns.push(email_pattern());
    assert!(
        StreamScanner::new_with_max_patterns(patterns, Arc::clone(&store), config.clone(), 10)
            .is_ok()
    );

    // Regex-bound patterns above the cap are still rejected.
    let regexes: Vec<ScanPattern> = (0..11)
        .map(|i| {
            ScanPattern::from_regex(&format!(r"token{i}-\d+"), Category::AuthToken, "rx").unwrap()
        })
        .collect();
    let err = StreamScanner::new_with_max_patterns(regexes, store, config, 10)
        .err()
        .expect("regex-bound patterns above the cap must be rejected");
    assert!(err.to_string().contains("regex pattern count"));
}

// ---- Word boundaries for name-category literals ----

#[test]
fn name_literal_requires_word_boundaries() {
    // A seeded login like `admin` must redact standalone occurrences but
    // never rewrite the inside of larger words, JSON keys, or path
    // segments (admin → Quinn turned `administrators` into
    // `Quinnistrators` and `dssadmin` into `dssQuinn`).
    let pat = ScanPattern::from_literal("admin", Category::Name, "login").unwrap();
    let scanner = test_scanner(vec![pat]);

    let input = b"user=admin administrators adminProperties dssadmin (admin)";
    let (out, stats) = scanner.scan_bytes(input).unwrap();
    let out = String::from_utf8(out).unwrap();

    assert_eq!(stats.matches_found, 2, "standalone occurrences only: {out}");
    assert!(
        !out.contains("user=admin"),
        "standalone value replaced: {out}"
    );
    assert!(
        out.contains("administrators") && out.contains("adminProperties"),
        "larger words must survive: {out}"
    );
    assert!(out.contains("dssadmin"), "path segment must survive: {out}");
    assert!(!out.contains("(admin)"), "delimited value replaced: {out}");
}

#[test]
fn token_literal_still_matches_inside_larger_strings() {
    // Word boundaries are a name-category rule only — a real secret
    // embedded in a URL or a longer token must still be caught.
    let pat = ScanPattern::from_literal("sekrit12345", Category::AuthToken, "token").unwrap();
    let scanner = test_scanner(vec![pat]);
    let (out, stats) = scanner
        .scan_bytes(b"https://api.example.com/?key=Xsekrit12345Y")
        .unwrap();
    assert_eq!(stats.matches_found, 1);
    assert!(!String::from_utf8(out).unwrap().contains("sekrit12345"));
}

// ---- Fail-closed on invalid capture bounds ----

#[test]
fn invalid_capture_bounds_fail_closed() {
    // Capture bounds outside the match bounds should be impossible with
    // the regex crate; if they ever occur, the match must be replaced in
    // full — never emitted verbatim.
    let scanner = test_scanner(vec![email_pattern()]);
    let committed = b"user alice@corp.com done";
    let m = RawMatch {
        start: 5,
        end: 19,
        pattern_idx: 0,
        capture: Some((3, 100)), // deliberately outside match bounds
    };
    let mut stats = ScanStats::default();
    let mut out = Vec::new();
    let mut counts = vec![0u64; 1];
    scanner
        .apply_replacements(
            committed,
            &[m],
            &mut stats,
            &mut out,
            &mut counts,
            0,
            0,
            &mut |_| {},
        )
        .unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        !text.contains("alice@corp.com"),
        "match emitted unreplaced: {text}"
    );
    assert!(
        text.starts_with("user ") && text.ends_with(" done"),
        "{text}"
    );
    assert_eq!(stats.replacements_applied, 1);
    assert_eq!(counts[0], 1);
}

// ---- Construction ----

#[test]
fn scanner_creation() {
    let scanner = test_scanner(vec![email_pattern()]);
    assert_eq!(scanner.pattern_count(), 1);
}

#[test]
fn invalid_config_zero_chunk() {
    let gen = Arc::new(HmacGenerator::new([0u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let result = StreamScanner::new(vec![], store, ScanConfig::new(0, 0));
    assert!(result.is_err());
}

#[test]
fn invalid_config_overlap_ge_chunk() {
    let gen = Arc::new(HmacGenerator::new([0u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let result = StreamScanner::new(vec![], store, ScanConfig::new(100, 100));
    assert!(result.is_err());
}

// ---- Empty / no-match cases ----

#[test]
fn empty_input() {
    let scanner = test_scanner(vec![email_pattern()]);
    let (output, stats) = scanner.scan_bytes(b"").unwrap();
    assert_eq!(output.len(), 0);
    assert_eq!(stats.matches_found, 0);
    assert_eq!(stats.bytes_processed, 0);
}

#[test]
fn no_matches() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"There are no email addresses here.";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(output, input.as_slice());
    assert_eq!(stats.matches_found, 0);
}

// ---- Single match ----

#[test]
fn single_email_replaced() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"Contact alice@corp.com for help.";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.matches_found, 1);
    assert_eq!(stats.replacements_applied, 1);
    // Original must not appear in output.
    assert!(!output
        .windows(b"alice@corp.com".len())
        .any(|w| w == b"alice@corp.com"));
    // Replacement should contain the @ from the domain-preserving email.
    let output_str = String::from_utf8_lossy(&output);
    assert!(output_str.contains("@corp.com"));
    // Length preserved: output is same total length as input.
    assert_eq!(output.len(), input.len(), "length must be preserved");
    // Surrounding text preserved.
    assert!(output_str.starts_with("Contact "));
    assert!(output_str.ends_with(" for help."));
}

// ---- Multiple matches ----

#[test]
fn multiple_emails_replaced() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"From alice@corp.com to bob@corp.com cc admin@corp.com";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.matches_found, 3);
    let out_str = String::from_utf8_lossy(&output);
    assert!(!out_str.contains("alice@corp.com"));
    assert!(!out_str.contains("bob@corp.com"));
    assert!(!out_str.contains("admin@corp.com"));
}

// ---- Same secret gets same replacement ----

#[test]
fn same_secret_same_replacement() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"First alice@corp.com then alice@corp.com again.";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.matches_found, 2);
    let out_str = String::from_utf8_lossy(&output);
    // Both occurrences should be replaced with the same value.
    // With length-preserving replacements, look for the preserved domain.
    let parts: Vec<&str> = out_str.split("@corp.com").collect();
    // 3 parts = 2 occurrences of the replacement.
    assert_eq!(parts.len(), 3);
}

// ---- Literal pattern ----

#[test]
fn literal_pattern_matched() {
    let pat = ScanPattern::from_literal(
        "SECRET_API_KEY_12345",
        Category::Custom("api_key".into()),
        "api_key",
    )
    .unwrap();
    let scanner = test_scanner(vec![pat]);
    let input = b"key=SECRET_API_KEY_12345&foo=bar";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.matches_found, 1);
    assert!(!output
        .windows(b"SECRET_API_KEY_12345".len())
        .any(|w| w == b"SECRET_API_KEY_12345"));
}

// ---- Multiple pattern types ----

#[test]
fn multiple_pattern_types() {
    let scanner = test_scanner(vec![email_pattern(), ipv4_pattern()]);
    let input = b"Server 192.168.1.100 contact admin@server.com";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.matches_found, 2);
    let out_str = String::from_utf8_lossy(&output);
    assert!(!out_str.contains("192.168.1.100"));
    assert!(!out_str.contains("admin@server.com"));
    assert_eq!(*stats.pattern_counts.get("email").unwrap(), 1);
    assert_eq!(*stats.pattern_counts.get("ipv4").unwrap(), 1);
}

// ---- Chunk boundary: match spans two chunks ----

#[test]
fn match_at_chunk_boundary() {
    // Use a very small chunk size so the email straddles a boundary.
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let scanner = StreamScanner::new(
        vec![email_pattern()],
        store,
        ScanConfig {
            chunk_size: 20, // very small
            overlap_size: 16,
        },
    )
    .unwrap();

    // Place an email address that will definitely straddle a boundary.
    let input = b"AAAAAAAAAAAAAAAA alice@corp.com BBBBBBBBBBBBB";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.matches_found, 1);
    let out_str = String::from_utf8_lossy(&output);
    assert!(!out_str.contains("alice@corp.com"));
    assert!(out_str.contains("@corp.com"), "domain must be preserved");
}

/// Helper: unbounded token pattern (no length cap), like a URL/key body.
fn token_pattern() -> ScanPattern {
    ScanPattern::from_regex(r"TOK[A-Za-z0-9]+", Category::AuthToken, "tok").unwrap()
}

// ---- Over-long match boundary leak (regression) ----

#[test]
fn long_match_exceeding_overlap_is_fully_replaced() {
    // A token longer than `overlap` (16) but shorter than `chunk` (64) must
    // be carried whole across the boundary and replaced exactly once — no
    // raw bytes may survive and it must not be split into two mappings.
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let scanner = StreamScanner::new(
        vec![token_pattern()],
        Arc::clone(&store),
        ScanConfig {
            chunk_size: 64,
            overlap_size: 16,
        },
    )
    .unwrap();

    let secret = format!("TOK{}", "A".repeat(40)); // 43 bytes > overlap, < chunk
    let input = format!("{} {} {}", "X".repeat(30), secret, "Y".repeat(30));
    let (output, stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert!(!out.contains("AAAAAAAAAA"), "raw token bytes leaked: {out}");
    assert!(!out.contains(&secret), "full token survived: {out}");
    assert_eq!(stats.matches_found, 1, "token must match exactly once");
    assert_eq!(store.len(), 1, "token must map to a single replacement");
    assert_eq!(
        output.len(),
        input.len(),
        "length must be preserved for a non-overlong match"
    );
}

#[test]
fn overlong_match_is_redacted_not_leaked() {
    // A single token longer than `max_carry` (== chunk_size, 64) cannot be
    // buffered; it must be redacted with the marker and leak zero bytes.
    let scanner = test_scanner(vec![token_pattern()]); // chunk 64, overlap 16
    let secret = format!("TOK{}", "A".repeat(500)); // 503 bytes > chunk
    let input = format!("before {secret} after");
    let (output, _stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert!(
        !out.contains("AAAAAAAAAA"),
        "overlong token leaked raw bytes: {out}"
    );
    assert!(
        out.contains(std::str::from_utf8(OVERLONG_MARKER).unwrap()),
        "overlong token must be redacted with the marker: {out}"
    );
    assert!(out.starts_with("before "), "prefix preserved: {out}");
    assert!(
        out.ends_with(" after"),
        "suffix after the run preserved: {out}"
    );
}

#[test]
fn overlong_match_running_to_eof_is_redacted() {
    // The over-long run never hits a whitespace boundary before EOF — every
    // remaining byte must be consumed, leaking nothing.
    let scanner = test_scanner(vec![token_pattern()]);
    let secret = format!("TOK{}", "A".repeat(500));
    let input = format!("before {secret}");
    let (output, _stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert!(!out.contains("AAAAAAAAAA"), "leaked to EOF: {out}");
    assert!(
        out.contains(std::str::from_utf8(OVERLONG_MARKER).unwrap()),
        "must redact with marker: {out}"
    );
    assert!(out.starts_with("before "), "prefix preserved: {out}");
}

#[test]
fn length_bounds_filter_matches() {
    // A digit-run pattern bounded to 4..=8 bytes: shorter and longer runs
    // pass through untouched; in-range runs are replaced.
    let pat = ScanPattern::from_regex(r"[0-9]+", Category::Custom("num".into()), "num")
        .unwrap()
        .with_length_bounds(4, 8);
    let scanner = test_scanner(vec![pat]);

    let input = b"a 12 b 1234 c 1234567890 d";
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert_eq!(stats.matches_found, 1, "only the 4-digit run is in range");
    assert!(out.contains("12 "), "short run preserved: {out}");
    assert!(out.contains("1234567890"), "long run preserved: {out}");
    assert!(!out.contains(" 1234 "), "in-range run replaced: {out}");
    assert_eq!(output.len(), input.len(), "length preserved");
}

#[test]
fn hostname_literals_are_word_bounded() {
    // A discovered hostname literal must not rewrite inside a longer
    // word, but must still match next to dots/colons/slashes.
    let pat = ScanPattern::from_literal("corp-db", Category::Hostname, "field:hostname").unwrap();
    let scanner = test_scanner(vec![pat]);
    let input = "host=corp-db url=https://corp-db:5432/x name=mycorp-dbx";
    let (output, _) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);
    assert!(
        !out.contains("host=corp-db "),
        "bare occurrence replaced: {out}"
    );
    assert!(
        !out.contains("https://corp-db:"),
        "URL host replaced: {out}"
    );
    assert!(
        out.contains("mycorp-dbx"),
        "substring inside longer word preserved: {out}"
    );
}

#[test]
fn hostname_literals_match_inside_hyphenated_names() {
    // `-` is a boundary for hostname literals: a discovered hostname
    // inside a longer hyphenated name (pod names, backup files, replica
    // names) is still an occurrence and must be rewritten. Alphanumeric
    // neighbours still block the match.
    let pat = ScanPattern::from_literal("gitlab01", Category::Hostname, "field:hostname").unwrap();
    let scanner = test_scanner(vec![pat]);
    let input = "gitlab01-sidekiq-0 backup-gitlab01.tar pg-gitlab01-replica \
                 /backups/gitlab01-20261201 mygitlab01x";
    let (output, stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);
    assert_eq!(stats.matches_found, 4, "{out}");
    assert!(out.contains("mygitlab01x"), "alnum-bounded kept: {out}");
    assert_eq!(out.matches("gitlab01").count(), 1, "{out}");
}

#[test]
fn hex_run_guard_keeps_macs_next_to_ordinary_words() {
    // A word that merely ends in a hex letter/digit before a separator is
    // not a hex run — the adjacent MAC must still be replaced.
    let pat = ScanPattern::from_regex(
        r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b",
        Category::MacAddress,
        "mac_address",
    )
    .unwrap()
    .with_hex_run_guard();
    let scanner = test_scanner(vec![pat]);
    for (input, mac) in [
        ("nic-aa-bb-cc-dd-ee-ff", "aa-bb-cc-dd-ee-ff"),
        ("eth0-52:54:00:12:34:56", "52:54:00:12:34:56"),
        ("id=a-de:ad:be:ef:00:42 x", "de:ad:be:ef:00:42"),
    ] {
        let (output, _) = scanner.scan_bytes(input.as_bytes()).unwrap();
        let out = String::from_utf8_lossy(&output);
        assert!(!out.contains(mac), "{input} -> {out}");
    }
}

#[test]
fn hex_run_guard_skips_fingerprints_and_timestamps() {
    // The first six octets of a colon-hex SHA-256 fingerprint satisfy
    // the MAC regex (`:` is a non-word char, so `\b` succeeds mid-run);
    // the hex-run guard must reject them, while a standalone MAC is
    // still replaced.
    let pat = ScanPattern::from_regex(
        r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b",
        Category::MacAddress,
        "mac_address",
    )
    .unwrap()
    .with_hex_run_guard();
    let scanner = test_scanner(vec![pat]);

    let fingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
    let timestamp = "2022-08-24-03-15-59-000000";
    let mac = "de:ad:be:ef:00:42";
    let input = format!("fp={fingerprint} ts={timestamp} mac={mac}");
    let (output, stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert!(
        out.contains(fingerprint),
        "fingerprint must not be mangled: {out}"
    );
    assert!(out.contains(timestamp), "timestamp must survive: {out}");
    assert!(!out.contains(mac), "standalone MAC must be replaced: {out}");
    assert_eq!(stats.matches_found, 1);
}

#[test]
fn literal_seed_acceptable_gates_short_and_pure_digit() {
    assert!(!literal_seed_acceptable("abc"), "below length floor");
    assert!(!literal_seed_acceptable("2026"), "4-digit year rejected");
    assert!(!literal_seed_acceptable("8080"), "4-digit port rejected");
    assert!(literal_seed_acceptable("12345"), "5-digit value passes");
    assert!(literal_seed_acceptable("202a"), "mixed 4-char value passes");
    assert!(literal_seed_acceptable("host"), "alpha 4-char value passes");
}

#[test]
fn min_entropy_filters_matches() {
    // A 20-char alphanumeric run with a 3.6 bits/byte entropy floor: a
    // low-entropy repeated-character run matches the regex but is
    // rejected by the entropy gate, while a high-entropy run is replaced.
    let pat = ScanPattern::from_regex(
        r"[A-Za-z0-9]{20}",
        Category::Custom("num".into()),
        "high_entropy_token",
    )
    .unwrap()
    .with_min_entropy(3.6);
    let scanner = test_scanner(vec![pat]);

    let low = "a".repeat(20);
    let high = "aB3xQ7pL9mZ2vN5kR8tY";
    let input = format!("low={low} high={high}");
    let (output, stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert_eq!(stats.matches_found, 1, "only the high-entropy run matches");
    assert!(out.contains(&low), "low-entropy run preserved: {out}");
    assert!(!out.contains(high), "high-entropy run replaced: {out}");
}

#[test]
fn min_entropy_gates_capture_group_not_full_match() {
    // The prefix "tok-" is low entropy on its own, but the gate must
    // apply to capture group 1 (the token after the prefix), not the
    // full match — otherwise a legitimately high-entropy token would be
    // rejected because the fixed low-entropy prefix drags the average
    // full-match entropy down below the threshold.
    let pat = ScanPattern::from_regex(
        r"tok-([A-Za-z0-9]{20})",
        Category::AuthToken,
        "prefixed_token",
    )
    .unwrap()
    .with_min_entropy(3.6);
    let scanner = test_scanner(vec![pat]);

    let input = "seen tok-aB3xQ7pL9mZ2vN5kR8tY here";
    let (output, stats) = scanner.scan_bytes(input.as_bytes()).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert_eq!(stats.matches_found, 1, "capture group entropy accepted");
    assert!(out.contains("tok-"), "prefix preserved: {out}");
    assert!(
        !out.contains("aB3xQ7pL9mZ2vN5kR8tY"),
        "capture group replaced: {out}"
    );
}

// ---- Large input requiring many chunks ----

#[test]
fn large_input_many_chunks() {
    let scanner = test_scanner(vec![email_pattern()]);

    // Build a ~2 KiB input with emails sprinkled in.
    let mut input = Vec::new();
    let filler = b"Lorem ipsum dolor sit amet. ";
    for i in 0..20 {
        input.extend_from_slice(filler);
        let email = format!("user{}@example.com ", i);
        input.extend_from_slice(email.as_bytes());
    }

    let (output, stats) = scanner.scan_bytes(&input).unwrap();
    assert_eq!(stats.matches_found, 20);
    let out_str = String::from_utf8_lossy(&output);
    for i in 0..20 {
        let email = format!("user{}@example.com", i);
        assert!(!out_str.contains(&email));
    }
}

#[test]
fn scan_bytes_with_progress_preserves_output_and_stats() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"Contact alice@corp.com and bob@corp.com for help.";

    let (baseline_output, baseline_stats) = scanner.scan_bytes(input).unwrap();

    let mut updates = Vec::new();
    let (progress_output, progress_stats) = scanner
        .scan_bytes_with_progress(input, |progress| updates.push(progress.clone()))
        .unwrap();

    assert_eq!(progress_output, baseline_output);
    assert_eq!(
        progress_stats.bytes_processed,
        baseline_stats.bytes_processed
    );
    assert_eq!(progress_stats.bytes_output, baseline_stats.bytes_output);
    assert_eq!(progress_stats.matches_found, baseline_stats.matches_found);
    assert_eq!(
        progress_stats.replacements_applied,
        baseline_stats.replacements_applied
    );
    assert_ne!(updates.len(), 0);
    assert_eq!(updates.last().unwrap().bytes_processed, input.len() as u64);
    assert_eq!(
        updates.last().unwrap().total_bytes,
        Some(input.len() as u64)
    );
    assert_eq!(updates.last().unwrap().matches_found, 2);
}

#[test]
fn scan_reader_with_progress_reports_multiple_updates_for_multi_chunk_input() {
    let scanner = test_scanner(vec![email_pattern()]);
    let mut input = Vec::new();
    for i in 0..8 {
        input.extend_from_slice(b"padding padding padding ");
        input.extend_from_slice(format!("user{i}@example.com ").as_bytes());
    }

    let mut output = Vec::new();
    let mut updates = Vec::new();
    let stats = scanner
        .scan_reader_with_callbacks(
            &input[..],
            &mut output,
            Some(input.len() as u64),
            |progress| {
                updates.push(progress.clone());
            },
            |_| {},
        )
        .unwrap();

    assert!(updates.len() >= 2);
    assert_eq!(
        updates.last().unwrap().bytes_processed,
        stats.bytes_processed
    );
    assert_eq!(updates.last().unwrap().bytes_output, stats.bytes_output);
    assert_eq!(
        updates.last().unwrap().total_bytes,
        Some(input.len() as u64)
    );
}

// ---- Scan via Read/Write interface ----

#[test]
fn scan_reader_writer() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"hello alice@corp.com world";
    let mut output = Vec::new();
    let stats = scanner.scan_reader(&input[..], &mut output).unwrap();
    assert_eq!(stats.matches_found, 1);
    let out_str = String::from_utf8_lossy(&output);
    assert!(out_str.contains("@corp.com"), "domain must be preserved");
}

// ---- Pattern compile error ----

#[test]
fn invalid_regex_pattern() {
    let result = ScanPattern::from_regex("[invalid(", Category::Email, "bad");
    assert!(result.is_err());
}

// ---- Default config ----

#[test]
fn default_config_valid() {
    ScanConfig::default().validate().unwrap();
}

// ---- Config edge cases ----

#[test]
fn config_chunk_1_overlap_0() {
    // Extreme but valid: 1-byte chunks, no overlap.
    // Won't catch multi-byte patterns, but should not crash.
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let scanner = StreamScanner::new(vec![], store, ScanConfig::new(1, 0)).unwrap();
    let (output, _) = scanner.scan_bytes(b"hello").unwrap();
    assert_eq!(output, b"hello");
}

// ---- ScanStats equality (exercises the PartialEq derive) ----

#[test]
fn scan_stats_equality() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"hello alice@corp.com world";
    let (_, stats_a) = scanner.scan_bytes(input).unwrap();
    let (_, stats_b) = scanner.scan_bytes(input).unwrap();
    // Identical inputs produce identical stats.
    assert_eq!(
        stats_a, stats_b,
        "identical inputs must produce identical stats"
    );
    // Values are correct — not just equal to each other.
    assert_eq!(stats_a.matches_found, 1, "one email in input");
    assert_eq!(stats_a.replacements_applied, 1);
    assert_eq!(stats_a.bytes_processed, input.len() as u64);
    assert_eq!(*stats_a.pattern_counts.get("email").unwrap_or(&0), 1);
    // No-match run produces zeroed counters.
    let (_, stats_empty) = scanner.scan_bytes(b"no matches here").unwrap();
    assert_ne!(stats_a, stats_empty);
    assert_eq!(stats_empty.matches_found, 0);
    assert_eq!(stats_empty.replacements_applied, 0);
}

// ---- on_match line number and byte offset accuracy ----

#[test]
fn on_match_reports_correct_line_and_byte_offset() {
    // alice@corp.com starts after "line one\n" (9 bytes) → byte 9, line 2.
    // bob@corp.com starts after "line one\nalice@corp.com\nline three\n"
    //   = 9 + 14 + 1 + 10 + 1 = 35 bytes → byte 35, line 4.
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"line one\nalice@corp.com\nline three\nbob@corp.com\n";
    let mut locations = Vec::new();
    let mut output = Vec::new();
    scanner
        .scan_reader_with_callbacks(
            &input[..],
            &mut output,
            None,
            |_| {},
            |loc| locations.push(loc),
        )
        .unwrap();
    assert_eq!(locations.len(), 2);
    assert_eq!(locations[0].line, 2, "alice must be on line 2");
    assert_eq!(locations[0].byte_offset, 9, "alice must start at byte 9");
    assert_eq!(locations[1].line, 4, "bob must be on line 4");
    assert_eq!(locations[1].byte_offset, 35, "bob must start at byte 35");
}

// ---- Cross-chunk newline accumulation ----

#[test]
fn on_match_line_numbers_stable_across_chunk_sizes() {
    // alice@corp.com starts after "line one\n" (9 bytes) → byte 9, line 2.
    // bob@corp.com starts after "line one\nalice@corp.com\nline three\n"
    //   = 9 + 14 + 1 + 10 + 1 = 35 bytes → byte 35, line 4.
    // Running the same input through different chunk sizes exercises
    // newlines_before_window accumulation across chunk boundaries.
    let input = b"line one\nalice@corp.com\nline three\nbob@corp.com\n";
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));

    for chunk_size in [16usize, 20, 24, 32, 64] {
        let scanner = StreamScanner::new(
            vec![email_pattern()],
            Arc::clone(&store),
            ScanConfig::new(chunk_size, 14),
        )
        .unwrap();

        let mut locations = Vec::new();
        let mut output = Vec::new();
        scanner
            .scan_reader_with_callbacks(
                &input[..],
                &mut output,
                None,
                |_| {},
                |loc| locations.push(loc),
            )
            .unwrap();

        assert_eq!(
            locations.len(),
            2,
            "chunk_size={chunk_size}: expected 2 matches"
        );
        assert_eq!(
            locations[0].line, 2,
            "chunk_size={chunk_size}: alice must be on line 2"
        );
        assert_eq!(
            locations[0].byte_offset, 9,
            "chunk_size={chunk_size}: alice must start at byte 9"
        );
        assert_eq!(
            locations[1].line, 4,
            "chunk_size={chunk_size}: bob must be on line 4"
        );
        assert_eq!(
            locations[1].byte_offset, 35,
            "chunk_size={chunk_size}: bob must start at byte 35"
        );
    }
}

// ---- Bytes output tracking ----

#[test]
fn bytes_output_preserved_on_replacement() {
    let scanner = test_scanner(vec![email_pattern()]);
    let input = b"a@b.cc"; // short email
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    assert_eq!(stats.bytes_processed, input.len() as u64);
    assert_eq!(stats.bytes_output, output.len() as u64);
    // Length-preserving: output length matches input length.
    assert_eq!(output.len(), input.len());
}

#[test]
fn randomized_length_decorrelates_numeric_output() {
    use crate::generator::{LengthPolicy, RandomGenerator};
    // A short numeric value under Randomized is replaced by a band-length
    // digit run (8..=18 digits), so the output no longer matches the input
    // length and bytes_output diverges from bytes_processed.
    let gen = Arc::new(RandomGenerator::new().with_length_policy(LengthPolicy::Randomized));
    let store = Arc::new(MappingStore::new(gen, None));
    let pat = ScanPattern::from_regex(r"\b\d{4,}\b", Category::Phone, "num").unwrap();
    let scanner = StreamScanner::new(
        vec![pat],
        store,
        ScanConfig {
            chunk_size: 64,
            overlap_size: 16,
        },
    )
    .unwrap();
    let input = b"id=123456 end"; // the value "123456" is 6 digits
    let (output, stats) = scanner.scan_bytes(input).unwrap();
    let out = String::from_utf8(output).unwrap();
    assert!(!out.contains("123456"), "value must be replaced: {out}");
    assert_eq!(stats.replacements_applied, 1);
    assert_eq!(stats.bytes_output, out.len() as u64);
    assert!(
        stats.bytes_output > stats.bytes_processed,
        "randomized replacement (>=8 digits) must lengthen a 6-digit value: \
         processed={} output={}",
        stats.bytes_processed,
        stats.bytes_output
    );
}
