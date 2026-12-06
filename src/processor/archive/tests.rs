//! Unit tests for the archive processor.

use super::*;
use crate::category::Category;
use crate::generator::HmacGenerator;
use crate::processor::limits::{MAX_ARCHIVE_DEPTH, STRUCTURED_ENTRY_SIZE};
use crate::processor::profile::{FieldRule, FileTypeProfile};
use crate::processor::registry::ProcessorRegistry;
use crate::scanner::{ScanConfig, ScanPattern};
use std::io::Cursor;
use std::sync::Mutex;

/// Build a test archive processor with an email pattern and a JSON profile.
fn make_archive_processor() -> ArchiveProcessor {
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));

    let patterns = vec![
        ScanPattern::from_regex(
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
            Category::Email,
            "email",
        )
        .unwrap(),
        ScanPattern::from_literal("SUPERSECRET", Category::Custom("api_key".into()), "api_key")
            .unwrap(),
    ];

    let scanner =
        Arc::new(StreamScanner::new(patterns, Arc::clone(&store), ScanConfig::default()).unwrap());

    let registry = Arc::new(ProcessorRegistry::with_builtins());

    let profiles = vec![FileTypeProfile::new(
        "json",
        vec![FieldRule::new("*").with_category(Category::Custom("field".into()))],
    )
    .with_extension(".json")];

    ArchiveProcessor::new(registry, scanner, store, profiles)
}

// -- command_output discovery seeds other entries ------------------------

#[test]
fn command_output_discovery_scrubs_bare_occurrences_in_other_entries() {
    // A hostname captured from a `> hostname --fqdn` block must also be
    // scrubbed where it appears bare (no keyword context) in sibling
    // entries. Mirrors the CLI's two-phase flow: discovery pre-pass
    // populates the store, then the main pass runs with the discovered
    // values seeded into the scanner as literals.
    let gen = Arc::new(HmacGenerator::new([42u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    let base_scanner =
        Arc::new(StreamScanner::new(vec![], Arc::clone(&store), ScanConfig::default()).unwrap());
    let registry = Arc::new(ProcessorRegistry::with_builtins());
    let profiles = vec![FileTypeProfile::new(
        "command_output",
        vec![FieldRule::new("hostname*")
            .with_category(Category::Hostname)
            .with_min_length(2)],
    )
    .with_extension(".txt")
    .with_include("diag.txt")];

    let input = build_test_tar(&[
        (
            "diag.txt",
            b"> hostname --fqdn\ndss-prod-01.corp.example.com\n" as &[u8],
        ),
        (
            "backend.log",
            b"connecting to dss-prod-01.corp.example.com:10001 failed\n",
        ),
    ]);

    // Phase 1: discovery populates the store from profile-matched entries.
    let discovery = ArchiveProcessor::new(
        Arc::clone(&registry),
        Arc::clone(&base_scanner),
        Arc::clone(&store),
        profiles.clone(),
    );
    discovery.discover_profiles_tar(&input[..]).unwrap();

    // Phase 2: main pass with discovered values seeded as literals.
    let extra: Vec<ScanPattern> = store
        .iter()
        .map(|(category, original, _)| {
            ScanPattern::from_literal(original.as_str(), category, "discovered").unwrap()
        })
        .collect();
    assert!(!extra.is_empty(), "discovery must have found the hostname");
    let augmented = Arc::new(base_scanner.with_extra_literals(extra).unwrap());
    let proc = ArchiveProcessor::new(registry, augmented, store, profiles);

    let mut output = Vec::new();
    proc.process_tar(&input[..], &mut output).unwrap();
    let out = String::from_utf8_lossy(&output);

    assert!(
        !out.contains("dss-prod-01.corp.example.com"),
        "hostname must be gone from every entry: {out}"
    );
    assert!(
        out.contains("connecting to ") && out.contains(":10001 failed"),
        "log context preserved: {out}"
    );
}

// -- Entropy pass -------------------------------------------------------

#[test]
fn entropy_configs_apply_to_archive_entries() {
    // `kind: entropy` rules and --entropy-threshold must work inside
    // archives: a raw single-value secret file (no pattern match, no
    // profile) previously passed through archives untouched because the
    // entropy pass only ran in the CLI dispatch layer.
    let shared_secret = "FLwnxzdPdfIwcrav7PpjWEoYEc55HAcl2Aad0w8rfSsUvYoJHOlqlngm5UzH1zKJ";
    let input = build_test_tar(&[
        ("run/shared-secret.txt", shared_secret.as_bytes()),
        ("notes.txt", b"plain low entropy words only"),
    ]);

    let proc = make_archive_processor().with_entropy_configs(vec![crate::EntropyConfig {
        min_length: 40,
        charset: crate::EntropyCharset::Base64,
        ..Default::default()
    }]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();

    let out = String::from_utf8_lossy(&output);
    assert!(
        !out.contains(shared_secret),
        "high-entropy entry content must be replaced"
    );
    assert!(
        out.contains("plain low entropy words only"),
        "low-entropy entry must pass through"
    );
    let entry_stats = &stats.file_scan_stats["run/shared-secret.txt"];
    assert_eq!(entry_stats.pattern_counts["high_entropy_token"], 1);
}

/// Entropy only runs over buffered entries. An entry streamed instead
/// (`hint`: over the 256 MiB entropy cap) must not skip entropy
/// silently: strict fails naming the entry, non-strict still sanitizes.
fn entropy_skip_is_reported(hint: Option<u64>) {
    let entropy = || {
        vec![crate::EntropyConfig {
            min_length: 40,
            charset: crate::EntropyCharset::Base64,
            ..Default::default()
        }]
    };
    let data: &[u8] = b"contact alice@corp.com\n";

    let strict = make_archive_processor()
        .with_entropy_configs(entropy())
        .with_strict(true);
    let mut out = Vec::new();
    let mut stats = ArchiveStats::default();
    let err = strict
        .sanitize_entry(
            "logs/app.log",
            &mut &data[..],
            &mut out,
            &mut stats,
            hint,
            0,
        )
        .expect_err("strict must fail when entropy cannot run");
    assert!(
        matches!(&err, SanitizeError::EntropySkipped { name, .. } if name == "logs/app.log"),
        "unexpected error: {err}"
    );

    let lenient = make_archive_processor().with_entropy_configs(entropy());
    let mut out = Vec::new();
    let mut stats = ArchiveStats::default();
    lenient
        .sanitize_entry(
            "logs/app.log",
            &mut &data[..],
            &mut out,
            &mut stats,
            hint,
            0,
        )
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("alice@corp.com"),
        "pattern pass still runs: {text}"
    );
}

/// Entries with no size hint (zip streams, gzip members) are buffered up to
/// the 256 MiB entropy cap like hinted ones, so entropy runs on them instead
/// of being reported as skipped. This holds with and without a matching
/// profile, and when the entry is over `--max-structured-size` but still fits
/// the entropy buffer.
fn hintless_entry_gets_entropy(proc: ArchiveProcessor, name: &str, data: &[u8]) {
    let secret = "FLwnxzdPdfIwcrav7PpjWEoYEc55HAcl2Aad0w8rfSsUvYoJHOlqlngm5UzH1zKJ";
    assert!(String::from_utf8_lossy(data).contains(secret));
    let proc = proc
        .with_entropy_configs(vec![crate::EntropyConfig {
            min_length: 40,
            charset: crate::EntropyCharset::Base64,
            ..Default::default()
        }])
        .with_strict(true);
    let mut out = Vec::new();
    let mut stats = ArchiveStats::default();
    proc.sanitize_entry(name, &mut &data[..], &mut out, &mut stats, None, 0)
        .unwrap_or_else(|e| panic!("{name}: entropy must run, not be skipped: {e}"));
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains(secret), "{name}: {text}");
    assert_eq!(
        stats.file_scan_stats[name].pattern_counts["high_entropy_token"], 1,
        "{name}"
    );
}

#[test]
fn entropy_runs_on_hintless_entries_without_a_profile() {
    hintless_entry_gets_entropy(
        make_archive_processor(),
        "logs/app.log",
        b"token FLwnxzdPdfIwcrav7PpjWEoYEc55HAcl2Aad0w8rfSsUvYoJHOlqlngm5UzH1zKJ\n",
    );
}

#[test]
fn entropy_runs_on_hintless_entries_over_the_structured_limit() {
    let data = format!(
        r#"{{"note":"FLwnxzdPdfIwcrav7PpjWEoYEc55HAcl2Aad0w8rfSsUvYoJHOlqlngm5UzH1zKJ","pad":"{}"}}"#,
        " ".repeat(200)
    );
    hintless_entry_gets_entropy(
        make_archive_processor().with_max_structured_size(64),
        "big.json",
        data.as_bytes(),
    );
}

#[test]
fn entropy_skip_is_reported_for_over_cap_entries() {
    entropy_skip_is_reported(Some(STRUCTURED_ENTRY_SIZE + 1));
}

/// `process_gz` with `--force-text` streams the compressed bytes whatever
/// their size, so the skip reason must say that, not blame the size cap.
#[test]
fn force_text_gz_entropy_skip_names_the_real_reason() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write as _;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"small\n").unwrap();
    let gz = enc.finish().unwrap();

    let proc = make_archive_processor()
        .with_force_text(true)
        .with_strict(true)
        .with_entropy_configs(vec![crate::EntropyConfig::default()]);
    let err = proc
        .process_gz("notes.txt.gz", &gz[..], Vec::new())
        .expect_err("strict fails when entropy cannot run");
    let SanitizeError::EntropySkipped { name, reason } = &err else {
        panic!("unexpected error: {err}");
    };
    assert_eq!(name, "notes.txt.gz");
    assert!(reason.contains("--force-text"), "reason: {reason}");
    assert!(!reason.contains("256 MiB"), "reason: {reason}");
}

/// An entry with no size hint used to be read into memory whole before the
/// structured pass. The read is now bounded by the structured-size limit; an
/// entry over it streams through the scanner with nothing lost.
#[test]
fn hintless_entry_read_is_bounded() {
    let proc = make_archive_processor().with_max_structured_size(64);
    // Valid JSON, so without the bound it would be parsed structurally.
    let data = format!(
        r#"{{"note":"contact alice@corp.com","pad":"{}","tail":"bob@corp.com tail-marker"}}"#,
        " ".repeat(200)
    )
    .into_bytes();

    let mut out = Vec::new();
    let mut stats = ArchiveStats::default();
    proc.sanitize_entry("big.json", &mut &data[..], &mut out, &mut stats, None, 0)
        .unwrap();

    assert_eq!(
        stats.file_methods["big.json"], "scanner",
        "streamed, not parsed"
    );
    assert_eq!(
        stats.total_input_bytes,
        data.len() as u64,
        "every byte read once"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("alice@corp.com") && !text.contains("bob@corp.com"),
        "{text}"
    );
    assert!(text.starts_with(r#"{"note":""#), "head kept: {text}");
    assert!(text.ends_with(" tail-marker\"}"), "tail kept: {text}");
}

// -- Tar tests ----------------------------------------------------------

fn build_test_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(1_700_000_000);
            header.set_cksum();
            builder.append_data(&mut header, *name, *data).unwrap();
        }
        builder.finish().unwrap();
    }
    buf
}

#[test]
fn tar_sanitizes_plaintext_with_scanner() {
    let proc = make_archive_processor();
    let input = build_test_tar(&[("readme.txt", b"Contact alice@corp.com for help.")]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.scanner_fallback, 1);
    assert_eq!(stats.structured_hits, 0);

    // Verify the output is a valid tar and the secret is gone.
    let mut archive = tar::Archive::new(&output[..]);
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut content = String::new();
        e.read_to_string(&mut content).unwrap();
        assert!(
            !content.contains("alice@corp.com"),
            "email should be sanitized: {content}"
        );
    }
}

#[test]
fn tar_sanitizes_json_with_structured_processor() {
    let proc = make_archive_processor();
    let json_content = br#"{"email": "bob@example.org", "name": "Bob"}"#;
    let input = build_test_tar(&[("config.json", json_content)]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.structured_hits, 1);
    assert_eq!(stats.scanner_fallback, 0);
    assert_eq!(
        stats.file_methods.get("config.json").unwrap(),
        "structured+scan:json"
    );

    // Verify sanitized output.
    let mut archive = tar::Archive::new(&output[..]);
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut content = String::new();
        e.read_to_string(&mut content).unwrap();
        assert!(
            !content.contains("bob@example.org"),
            "email should be sanitized"
        );
        assert!(!content.contains("Bob"), "name should be sanitized");
    }
}

// -- Single-file gzip entries --------------------------------------------

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn read_tar_entry(output: &[u8], name: &str) -> Vec<u8> {
    let mut archive = tar::Archive::new(output);
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        if e.path().unwrap().to_string_lossy() == name {
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            return buf;
        }
    }
    panic!("entry '{name}' not found in output tar");
}

#[test]
fn gz_entry_is_decompressed_scanned_and_recompressed() {
    // Regression (GitLab SOS eval): a rotated log like
    // `db-migrate.log.1.gz` must be sanitized as its decompressed content
    // and remain valid gzip afterwards — byte-level scanning of the
    // compressed stream corrupts it and can never match real plaintext.
    let proc = make_archive_processor();
    let inner = b"job start\ntoken=SUPERSECRET\njob end\n";
    let input = build_test_tar(&[("logs/db-migrate.log.1.gz", &gzip_bytes(inner)[..])]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();

    let entry = read_tar_entry(&output, "logs/db-migrate.log.1.gz");
    let mut dec = flate2::read::GzDecoder::new(&entry[..]);
    let mut text = String::new();
    dec.read_to_string(&mut text)
        .expect("output entry must still be valid gzip");
    assert!(
        !text.contains("SUPERSECRET"),
        "secret must be redacted inside the gzip: {text}"
    );
    assert!(
        text.contains("job start") && text.contains("job end"),
        "surrounding context preserved: {text}"
    );
    assert_eq!(
        stats.file_methods.get("logs/db-migrate.log.1.gz").unwrap(),
        "gzip:scanner"
    );
}

#[test]
fn gz_entry_with_structured_inner_name_uses_processor() {
    // `config.json.gz` must get the same structured treatment as
    // `config.json`: the profile matches on the decompressed inner name.
    let proc = make_archive_processor();
    let inner = br#"{"email": "bob@example.org"}"#;
    let input = build_test_tar(&[("config.json.gz", &gzip_bytes(inner)[..])]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();

    let entry = read_tar_entry(&output, "config.json.gz");
    let mut dec = flate2::read::GzDecoder::new(&entry[..]);
    let mut text = String::new();
    dec.read_to_string(&mut text).unwrap();
    assert!(!text.contains("bob@example.org"), "field redacted: {text}");
    assert_eq!(
        stats.file_methods.get("config.json.gz").unwrap(),
        "gzip:structured+scan:json"
    );
}

#[test]
fn gz_named_entry_that_is_not_gzip_falls_back_to_scanner() {
    // Plaintext (or a corrupt stream) behind a .gz name must still be
    // scanned, never passed through unexamined.
    let proc = make_archive_processor();
    let input = build_test_tar(&[("fake.log.gz", b"call alice@corp.com now" as &[u8])]);

    let mut output = Vec::new();
    proc.process_tar(&input[..], &mut output).unwrap();

    let entry = read_tar_entry(&output, "fake.log.gz");
    let text = String::from_utf8_lossy(&entry);
    assert!(
        !text.contains("alice@corp.com"),
        "fallback scan must redact the raw bytes: {text}"
    );
}

#[test]
fn standalone_gz_file_gets_structured_treatment() {
    // A `config.json.gz` passed directly as an input must get the same
    // treatment as a `.gz` entry inside an archive: decompress, sanitize
    // under the inner name (structured JSON here), recompress.
    let proc = make_archive_processor();
    let inner = br#"{"email": "bob@example.org"}"#;
    let input = gzip_bytes(inner);

    let mut output = Vec::new();
    let stats = proc
        .process_gz("config.json.gz", &input[..], &mut output)
        .unwrap();

    let mut dec = flate2::read::GzDecoder::new(&output[..]);
    let mut text = String::new();
    dec.read_to_string(&mut text)
        .expect("output must still be valid gzip");
    assert!(!text.contains("bob@example.org"), "field redacted: {text}");
    assert_eq!(
        stats.file_methods.get("config.json.gz").unwrap(),
        "gzip:structured+scan:json"
    );
    assert_eq!(stats.files_processed, 1);
}

#[test]
fn standalone_gz_that_is_not_gzip_falls_back_to_scanner() {
    // Plaintext behind a top-level .gz name must still be scanned raw,
    // never passed through unexamined.
    let proc = make_archive_processor();
    let mut output = Vec::new();
    proc.process_gz(
        "fake.log.gz",
        b"call alice@corp.com now" as &[u8],
        &mut output,
    )
    .unwrap();

    let text = String::from_utf8_lossy(&output);
    assert!(
        !text.contains("alice@corp.com"),
        "fallback scan must redact the raw bytes: {text}"
    );
}

#[test]
fn standalone_gz_force_text_scans_compressed_bytes() {
    // --force-text keeps the old behavior: the raw byte scanner runs over
    // the compressed stream. With no matching patterns the output is the
    // input, byte for byte.
    let proc = make_archive_processor().with_force_text(true);
    let input = gzip_bytes(b"nothing sensitive here");

    let mut output = Vec::new();
    proc.process_gz("data.txt.gz", &input[..], &mut output)
        .unwrap();
    assert_eq!(output, input, "force-text must not touch the gzip stream");
}

#[test]
fn archive_format_detects_standalone_gz() {
    assert_eq!(
        ArchiveFormat::from_path("x.log.gz"),
        Some(ArchiveFormat::Gz)
    );
    assert_eq!(
        ArchiveFormat::from_path("x.tar.gz"),
        Some(ArchiveFormat::TarGz)
    );
    assert_eq!(
        ArchiveFormat::from_path("x.tgz"),
        Some(ArchiveFormat::TarGz)
    );
    assert_eq!(ArchiveFormat::from_path(".gz"), None);
    assert_eq!(ArchiveFormat::from_path("plain.txt"), None);
}

#[test]
fn short_discovered_values_are_not_propagated_as_literals() {
    // Regression (GitLab SOS eval): a structured field holding a trivial
    // value ("ok", "2", "/") must not become a scan literal — as one it
    // rewrites every occurrence of those bytes in the entry, mangling
    // keys, digits, and timestamps.
    let proc = make_archive_processor();
    let json = br#"{"note": "ok", "tokens": "many-values-here"}"#;
    let input = build_test_tar(&[("config.json", json as &[u8])]);

    let mut output = Vec::new();
    proc.process_tar(&input[..], &mut output).unwrap();

    let text = String::from_utf8_lossy(&output).to_string();
    assert!(
        text.contains(r#""tokens""#),
        "the 'tokens' key must not be mangled by an 'ok' literal: {text}"
    );
    assert!(
        !text.contains("many-values-here"),
        "the long field value is still redacted: {text}"
    );
}

/// Regression: structured entries inside archives must preserve comments,
/// key order, and whitespace (byte-level), redacting only field values —
/// not re-serialize the parsed tree. Uses a scanner with NO pre-loaded
/// literals, so the field value is redacted purely via the per-entry
/// discovery delta; the same value embedded in a comment is redacted too.
#[test]
fn archive_structured_entry_preserves_comments_and_formatting() {
    let gen = Arc::new(HmacGenerator::new([7u8; 32]));
    let store = Arc::new(MappingStore::new(gen, None));
    // Empty pattern set: redaction of the email can only come from the
    // structured field discovery, not from a base regex.
    let scanner =
        Arc::new(StreamScanner::new(vec![], Arc::clone(&store), ScanConfig::default()).unwrap());
    let registry = Arc::new(ProcessorRegistry::with_builtins());
    let profiles = vec![FileTypeProfile::new(
        "yaml",
        vec![FieldRule::new("owner_email").with_category(Category::Email)],
    )
    .with_extension(".yaml")];
    let proc = ArchiveProcessor::new(registry, scanner, store, profiles);

    let yaml = b"# owner was secret.person@corp.test  (keep this comment)\nowner_email: secret.person@corp.test\nport: 8080\n";
    let input = build_test_tar(&[("settings.yaml", yaml)]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();
    assert_eq!(stats.structured_hits, 1);

    let mut archive = tar::Archive::new(&output[..]);
    let mut content = String::new();
    for entry in archive.entries().unwrap() {
        entry.unwrap().read_to_string(&mut content).unwrap();
    }

    // Secret email gone from both the field and the comment.
    assert!(
        !content.contains("secret.person@corp.test"),
        "email must be redacted everywhere: {content}"
    );
    // Formatting preserved byte-for-byte around the redactions: the comment
    // line (with its trailing text) and the unrelated `port` line survive,
    // and the file was not re-serialized into a different shape.
    assert!(
        content.starts_with("# owner was "),
        "leading comment must be preserved: {content}"
    );
    assert!(
        content.contains("(keep this comment)"),
        "comment trailing text must be preserved: {content}"
    );
    assert!(
        content.contains("\nport: 8080\n"),
        "unrelated line and surrounding whitespace must be untouched: {content}"
    );
    assert!(
        content.contains("owner_email: "),
        "key and `: ` separator must be preserved: {content}"
    );
}

#[test]
fn tar_preserves_metadata() {
    let proc = make_archive_processor();
    let input = build_test_tar(&[("data.txt", b"SUPERSECRET token here")]);

    let mut output = Vec::new();
    proc.process_tar(&input[..], &mut output).unwrap();

    let mut archive = tar::Archive::new(&output[..]);
    for entry in archive.entries().unwrap() {
        let e = entry.unwrap();
        let hdr = e.header();
        assert_eq!(hdr.mode().unwrap(), 0o644);
        assert_eq!(hdr.mtime().unwrap(), 1_700_000_000);
    }
}

#[test]
fn tar_handles_multiple_files() {
    let proc = make_archive_processor();
    let input = build_test_tar(&[
        ("a.txt", b"alice@corp.com"),
        ("b.json", br#"{"key":"value"}"#),
        ("c.log", b"no secrets here"),
    ]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 3);
    // b.json matched the JSON profile
    assert_eq!(stats.structured_hits, 1);
    // a.txt and c.log fall back to scanner
    assert_eq!(stats.scanner_fallback, 2);
}

#[test]
fn tar_passes_through_directories() {
    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);

        // Add a directory entry.
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, "mydir/", &b""[..])
            .unwrap();

        // Add a file.
        let mut file_header = tar::Header::new_gnu();
        file_header.set_size(5);
        file_header.set_mode(0o644);
        file_header.set_cksum();
        builder
            .append_data(&mut file_header, "mydir/hello.txt", &b"hello"[..])
            .unwrap();

        builder.finish().unwrap();
    }

    let proc = make_archive_processor();
    let mut output = Vec::new();
    let stats = proc.process_tar(&buf[..], &mut output).unwrap();

    assert_eq!(stats.entries_skipped, 1);
    assert_eq!(stats.files_processed, 1);
}

#[test]
fn tar_preserves_file_paths_longer_than_ustar_limit() {
    // Regression: GitLab SOS bundles nest files under a >100-byte
    // top-level directory; Header::set_path fails on such names.
    let long_dir = format!(
        "gitlabsos.sr-env-0a1b2c3d-omnibus_20260101-000000_{}",
        "gitaly-nginx-prometheus-psql-puma-redis-sidekiq"
    );
    let long_path = format!("{long_dir}/mpstat");
    assert!(long_path.len() > 100);

    let proc = make_archive_processor();
    let input = build_test_tar(&[(long_path.as_str(), b"cpu stats here".as_slice())]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();
    assert_eq!(stats.files_processed, 1);

    let mut archive = tar::Archive::new(&output[..]);
    let paths: Vec<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(paths, vec![long_path]);
}

#[test]
fn tar_preserves_long_directory_and_symlink_entries() {
    let long_dir = format!("{}/", "d".repeat(120));
    let link_path = format!("{}/current-log", "l".repeat(120));
    let link_target = format!("{}/log.2026-06-26", "t".repeat(120));

    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);

        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, long_dir.as_str(), &b""[..])
            .unwrap();

        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_cksum();
        builder
            .append_link(&mut link_header, link_path.as_str(), link_target.as_str())
            .unwrap();

        builder.finish().unwrap();
    }

    let proc = make_archive_processor();
    let mut output = Vec::new();
    let stats = proc.process_tar(&buf[..], &mut output).unwrap();
    assert_eq!(stats.entries_skipped, 2);

    let mut archive = tar::Archive::new(&output[..]);
    let mut entries = archive.entries().unwrap();

    let dir_entry = entries.next().unwrap().unwrap();
    assert_eq!(
        dir_entry
            .path()
            .unwrap()
            .to_string_lossy()
            .trim_end_matches('/'),
        long_dir.trim_end_matches('/')
    );

    let link_entry = entries.next().unwrap().unwrap();
    assert_eq!(
        link_entry.path().unwrap().to_string_lossy(),
        link_path.as_str()
    );
    assert_eq!(
        link_entry.link_name().unwrap().unwrap().to_string_lossy(),
        link_target.as_str()
    );
}

// -- Tar.gz tests -------------------------------------------------------

#[test]
fn tar_gz_round_trip() {
    let proc = make_archive_processor();

    // Build a tar and gzip it.
    let tar_data = build_test_tar(&[("secret.txt", b"Key is SUPERSECRET okay")]);
    let mut gz_input = Vec::new();
    {
        let mut encoder = flate2::write::GzEncoder::new(&mut gz_input, flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap();
    }

    let mut gz_output = Vec::new();
    let stats = proc.process_tar_gz(&gz_input[..], &mut gz_output).unwrap();

    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.scanner_fallback, 1);

    // Decompress and verify.
    let decoder = flate2::read::GzDecoder::new(&gz_output[..]);
    let mut archive = tar::Archive::new(decoder);
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut content = String::new();
        e.read_to_string(&mut content).unwrap();
        assert!(
            !content.contains("SUPERSECRET"),
            "secret should be sanitized: {content}"
        );
    }
}

// -- Zip tests ----------------------------------------------------------

fn build_test_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut buf);
        for (name, data) in entries {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zip.start_file(*name, options).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
fn zip_sanitizes_plaintext_with_scanner() {
    let proc = make_archive_processor();
    let zip_data = build_test_zip(&[("notes.txt", b"Reach alice@corp.com for info.")]);

    let reader = Cursor::new(&zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.scanner_fallback, 1);

    // Verify the output zip.
    let out_data = writer.into_inner();
    let mut zip_out = zip::ZipArchive::new(Cursor::new(out_data)).unwrap();
    let mut entry = zip_out.by_index(0).unwrap();
    let mut content = String::new();
    entry.read_to_string(&mut content).unwrap();
    assert!(
        !content.contains("alice@corp.com"),
        "email should be sanitized: {content}"
    );
}

#[test]
fn zip_sanitizes_json_with_structured_processor() {
    let proc = make_archive_processor();
    let json_content = br#"{"password": "hunter2", "host": "db.internal"}"#;
    let zip_data = build_test_zip(&[("settings.json", json_content)]);

    let reader = Cursor::new(&zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.structured_hits, 1);

    let out_data = writer.into_inner();
    let mut zip_out = zip::ZipArchive::new(Cursor::new(out_data)).unwrap();
    let mut entry = zip_out.by_index(0).unwrap();
    let mut content = String::new();
    entry.read_to_string(&mut content).unwrap();
    assert!(!content.contains("hunter2"), "password should be sanitized");
    assert!(!content.contains("db.internal"), "host should be sanitized");
}

#[test]
fn zip_preserves_directory_entries() {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut buf);

        let dir_options = zip::write::SimpleFileOptions::default();
        zip.add_directory("subdir/", dir_options).unwrap();

        let file_options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("subdir/data.txt", file_options).unwrap();
        zip.write_all(b"SUPERSECRET value").unwrap();

        zip.finish().unwrap();
    }

    let zip_data = buf.into_inner();
    let proc = make_archive_processor();
    let reader = Cursor::new(&zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.entries_skipped, 1); // directory
    assert_eq!(stats.files_processed, 1);
}

#[test]
fn zip_handles_multiple_files() {
    let proc = make_archive_processor();
    let zip_data = build_test_zip(&[
        ("file1.txt", b"alice@corp.com"),
        ("file2.json", br#"{"secret":"SUPERSECRET"}"#),
        ("file3.log", b"nothing to see"),
    ]);

    let reader = Cursor::new(&zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.files_processed, 3);
    assert_eq!(stats.structured_hits, 1); // JSON
    assert_eq!(stats.scanner_fallback, 2); // .txt + .log
}

#[test]
fn tar_progress_callback_receives_updates() {
    let updates = Arc::new(Mutex::new(Vec::new()));
    let proc = make_archive_processor().with_progress_callback({
        let updates = Arc::clone(&updates);
        Arc::new(move |progress| {
            updates
                .lock()
                .expect("archive progress lock")
                .push(progress.clone());
        })
    });
    let input = build_test_tar(&[("a.txt", b"alice@corp.com"), ("b.txt", b"SUPERSECRET")]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&input[..], &mut output).unwrap();
    let updates = updates.lock().unwrap();

    assert_eq!(updates.len(), 2);
    assert_eq!(updates.last().unwrap().entries_seen, 2);
    assert_eq!(
        updates.last().unwrap().files_processed,
        stats.files_processed
    );
    assert_eq!(updates.last().unwrap().total_entries, None);
}

#[test]
fn zip_progress_callback_reports_total_entries() {
    let updates = Arc::new(Mutex::new(Vec::new()));
    let proc = make_archive_processor().with_progress_callback({
        let updates = Arc::clone(&updates);
        Arc::new(move |progress| {
            updates
                .lock()
                .expect("archive progress lock")
                .push(progress.clone());
        })
    });
    let zip_data = build_test_zip(&[
        ("file1.txt", b"alice@corp.com"),
        ("file2.log", b"nothing to see"),
    ]);

    let reader = Cursor::new(&zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();
    let updates = updates.lock().unwrap();

    assert_eq!(updates.len(), 2);
    assert_eq!(
        updates.last().unwrap().files_processed,
        stats.files_processed
    );
    assert_eq!(updates.last().unwrap().total_entries, Some(2));
    assert_eq!(updates.last().unwrap().current_entry, "file2.log");
}

// -- Format detection tests ---------------------------------------------

#[test]
fn format_detection_from_path() {
    assert_eq!(
        ArchiveFormat::from_path("data.tar"),
        Some(ArchiveFormat::Tar)
    );
    assert_eq!(
        ArchiveFormat::from_path("data.tar.gz"),
        Some(ArchiveFormat::TarGz)
    );
    assert_eq!(
        ArchiveFormat::from_path("data.tgz"),
        Some(ArchiveFormat::TarGz)
    );
    assert_eq!(
        ArchiveFormat::from_path("data.zip"),
        Some(ArchiveFormat::Zip)
    );
    assert_eq!(
        ArchiveFormat::from_path("DATA.ZIP"),
        Some(ArchiveFormat::Zip)
    );
    assert_eq!(ArchiveFormat::from_path("photo.png"), None);
}

// -- Determinism / dedup tests ------------------------------------------

#[test]
fn same_secret_gets_same_replacement_across_entries() {
    let proc = make_archive_processor();
    let input = build_test_tar(&[
        ("a.txt", b"contact alice@corp.com"),
        ("b.txt", b"reach alice@corp.com"),
    ]);

    let mut output = Vec::new();
    proc.process_tar(&input[..], &mut output).unwrap();

    let mut archive = tar::Archive::new(&output[..]);
    let mut contents: Vec<String> = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut s = String::new();
        e.read_to_string(&mut s).unwrap();
        contents.push(s);
    }

    // Both files should have the *same* replacement for alice@corp.com.
    // Extract the replacement by removing the prefix.
    let replacement_a = contents[0].strip_prefix("contact ").unwrap();
    let replacement_b = contents[1].strip_prefix("reach ").unwrap();
    assert_eq!(
        replacement_a, replacement_b,
        "dedup should produce identical replacements"
    );
    assert!(!replacement_a.contains("alice@corp.com"));
}

// -- Auto-dispatch test -------------------------------------------------

#[test]
fn process_auto_dispatch_tar() {
    let proc = make_archive_processor();
    let tar_data = build_test_tar(&[("f.txt", b"SUPERSECRET")]);

    let reader = Cursor::new(tar_data);
    let writer = Cursor::new(Vec::new());
    let stats = proc.process(reader, writer, ArchiveFormat::Tar).unwrap();

    assert_eq!(stats.files_processed, 1);
}

#[test]
fn process_auto_dispatch_zip() {
    let proc = make_archive_processor();
    let zip_data = build_test_zip(&[("f.txt", b"SUPERSECRET")]);

    let reader = Cursor::new(zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc
        .process(reader, &mut writer, ArchiveFormat::Zip)
        .unwrap();

    assert_eq!(stats.files_processed, 1);
}

// -- Empty archive tests ------------------------------------------------

#[test]
fn tar_empty_archive() {
    let proc = make_archive_processor();
    let tar_data = build_test_tar(&[]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&tar_data[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 0);
    assert_eq!(stats.entries_skipped, 0);
}

#[test]
fn zip_empty_archive() {
    let proc = make_archive_processor();
    let zip_data = build_test_zip(&[]);

    let reader = Cursor::new(zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.files_processed, 0);
}

// sanitize_zip_entry_name

#[test]
fn zip_entry_name_clean_passthrough() {
    assert_eq!(sanitize_zip_entry_name("logs/app.log"), "logs/app.log");
    assert_eq!(sanitize_zip_entry_name("config.yaml"), "config.yaml");
    assert_eq!(sanitize_zip_entry_name("a/b/c.txt"), "a/b/c.txt");
}

#[test]
fn zip_entry_name_strips_leading_slash() {
    assert_eq!(sanitize_zip_entry_name("/etc/passwd"), "etc/passwd");
    assert_eq!(sanitize_zip_entry_name("///etc/passwd"), "etc/passwd");
}

#[test]
fn zip_entry_name_strips_dotdot() {
    assert_eq!(sanitize_zip_entry_name("../etc/passwd"), "etc/passwd");
    assert_eq!(
        sanitize_zip_entry_name("a/../../etc/passwd"),
        "a/etc/passwd"
    );
    assert_eq!(
        sanitize_zip_entry_name("../../root/.ssh/id_rsa"),
        "root/.ssh/id_rsa"
    );
}

#[test]
fn zip_entry_name_strips_leading_dot_slash() {
    assert_eq!(sanitize_zip_entry_name("./config.yaml"), "config.yaml");
    assert_eq!(sanitize_zip_entry_name("././config.yaml"), "config.yaml");
}

#[test]
fn zip_entry_name_backslash_normalised() {
    assert_eq!(sanitize_zip_entry_name("a\\b\\c.txt"), "a/b/c.txt");
    assert_eq!(sanitize_zip_entry_name("..\\etc\\passwd"), "etc/passwd");
}

#[test]
fn zip_entry_name_empty_result_replaced() {
    assert_eq!(sanitize_zip_entry_name("../.."), "_");
    assert_eq!(sanitize_zip_entry_name(""), "_");
    assert_eq!(sanitize_zip_entry_name("/"), "_");
}

#[test]
fn zip_entry_name_absolute_dotdot_combo() {
    assert_eq!(sanitize_zip_entry_name("/../etc/passwd"), "etc/passwd");
}

// -- ArchiveFilter tests ------------------------------------------------

#[test]
fn filter_empty_passes_everything() {
    let f = ArchiveFilter::new(vec![], vec![]).unwrap();
    assert!(f.is_empty());
    assert!(f.passes("config/app.yaml"));
    assert!(f.passes("logs/server.log"));
}

#[test]
fn filter_only_glob_includes_match() {
    let f = ArchiveFilter::new(vec!["**/*.json".into()], vec![]).unwrap();
    assert!(!f.is_empty());
    assert!(f.passes("config/settings.json"));
    assert!(f.passes("deep/nested/file.json"));
    assert!(!f.passes("config/settings.yaml"));
}

#[test]
fn filter_only_dir_prefix_includes_subtree() {
    let f = ArchiveFilter::new(vec!["config/".into()], vec![]).unwrap();
    assert!(f.passes("config/app.yaml"));
    assert!(f.passes("config/nested/db.yaml"));
    assert!(!f.passes("logs/server.log"));
}

#[test]
fn filter_dir_prefix_exact_match() {
    let f = ArchiveFilter::new(vec!["config/".into()], vec![]).unwrap();
    // Exact prefix without trailing separator should also match.
    assert!(f.passes("config"));
}

#[test]
fn filter_exclude_removes_match() {
    let f = ArchiveFilter::new(vec![], vec!["**/*.log".into()]).unwrap();
    assert!(!f.passes("logs/server.log"));
    assert!(f.passes("config/app.yaml"));
}

#[test]
fn filter_only_and_exclude_combined() {
    let f = ArchiveFilter::new(vec!["config/".into()], vec!["config/secrets.yaml".into()]).unwrap();
    assert!(f.passes("config/app.yaml"));
    assert!(!f.passes("config/secrets.yaml"));
    assert!(!f.passes("logs/server.log"));
}

#[test]
fn filter_invalid_glob_returns_error() {
    assert!(ArchiveFilter::new(vec!["[invalid".into()], vec![]).is_err());
    assert!(ArchiveFilter::new(vec![], vec!["[bad".into()]).is_err());
}

// -- ArchiveProcessor builder methods -----------------------------------

#[test]
fn builder_with_max_depth_clamps_at_max() {
    let proc = make_archive_processor().with_max_depth(999);
    assert_eq!(proc.max_depth, MAX_ARCHIVE_DEPTH);
}

#[test]
fn builder_with_max_depth_sets_value() {
    let proc = make_archive_processor().with_max_depth(2);
    assert_eq!(proc.max_depth, 2);
}

#[test]
fn builder_with_parallel_threshold_sets_value() {
    let proc = make_archive_processor().with_parallel_threshold(usize::MAX);
    assert_eq!(proc.parallel_threshold, usize::MAX);
}

#[test]
fn builder_with_force_text_enables_flag() {
    let proc = make_archive_processor().with_force_text(true);
    assert!(proc.force_text);
}

#[test]
fn builder_with_filter_applied_to_zip() {
    let proc = make_archive_processor()
        .with_filter(ArchiveFilter::new(vec!["**/*.json".into()], vec![]).unwrap());

    let zip_data = build_test_zip(&[
        ("config.json", br#"{"email":"alice@corp.com"}"#),
        ("notes.txt", b"alice@corp.com"),
    ]);

    let reader = Cursor::new(zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    // notes.txt is excluded by the filter — only config.json processed.
    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.entries_filtered, 1);
}

#[test]
fn builder_with_filter_applied_to_tar() {
    let proc = make_archive_processor()
        .with_filter(ArchiveFilter::new(vec!["**/*.json".into()], vec![]).unwrap());

    let tar_data = build_test_tar(&[
        ("config.json", br#"{"email":"alice@corp.com"}"#),
        ("notes.txt", b"alice@corp.com"),
    ]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&tar_data[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 1);
    assert_eq!(stats.entries_filtered, 1);
}

// -- Parallel path tests ------------------------------------------------

#[test]
fn parallel_tar_sanitizes_all_entries() {
    // parallel_threshold(0) forces parallel execution regardless of entry count.
    let proc = make_archive_processor().with_parallel_threshold(0);
    let tar_data = build_test_tar(&[
        ("a.txt", b"alice@corp.com"),
        ("b.txt", b"bob@corp.com"),
        ("c.txt", b"carol@corp.com"),
        ("d.txt", b"dave@corp.com"),
    ]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&tar_data[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 4);

    // Verify originals are gone (domain is preserved by email strategy, full addresses must not appear).
    let originals = [
        "alice@corp.com",
        "bob@corp.com",
        "carol@corp.com",
        "dave@corp.com",
    ];
    let mut archive = tar::Archive::new(&output[..]);
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut content = String::new();
        e.read_to_string(&mut content).unwrap();
        for orig in &originals {
            assert!(
                !content.contains(orig),
                "original secret leaked in {:?}",
                e.path()
            );
        }
    }
}

#[test]
fn parallel_tar_preserves_entry_order() {
    let proc = make_archive_processor().with_parallel_threshold(0);
    let tar_data = build_test_tar(&[
        ("first.txt", b"alice@corp.com"),
        ("second.txt", b"hello"),
        ("third.txt", b"bob@corp.com"),
    ]);

    let mut output = Vec::new();
    proc.process_tar(&tar_data[..], &mut output).unwrap();

    let mut archive = tar::Archive::new(&output[..]);
    let names: Vec<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().to_string())
        .collect();

    assert_eq!(names, vec!["first.txt", "second.txt", "third.txt"]);
}

#[test]
fn parallel_zip_sanitizes_all_entries() {
    let proc = make_archive_processor().with_parallel_threshold(0);
    let zip_data = build_test_zip(&[
        ("a.txt", b"alice@corp.com"),
        ("b.txt", b"bob@corp.com"),
        ("c.txt", b"carol@corp.com"),
        ("d.txt", b"dave@corp.com"),
    ]);

    let reader = Cursor::new(zip_data);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.files_processed, 4);

    let originals = [
        "alice@corp.com",
        "bob@corp.com",
        "carol@corp.com",
        "dave@corp.com",
    ];
    let out_data = writer.into_inner();
    let mut zip_out = zip::ZipArchive::new(Cursor::new(out_data)).unwrap();
    for i in 0..zip_out.len() {
        let mut entry = zip_out.by_index(i).unwrap();
        let mut content = String::new();
        entry.read_to_string(&mut content).unwrap();
        for orig in &originals {
            assert!(
                !content.contains(orig),
                "original secret leaked in entry {i}"
            );
        }
    }
}

#[test]
fn parallel_tar_mixed_structured_and_scanner() {
    let proc = make_archive_processor().with_parallel_threshold(0);
    let tar_data = build_test_tar(&[
        ("config.json", br#"{"email":"alice@corp.com","port":5432}"#),
        ("notes.txt", b"contact bob@corp.com for help"),
        ("data.json", br#"{"email":"carol@corp.com"}"#),
        ("readme.txt", b"dave@corp.com is the owner"),
    ]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&tar_data[..], &mut output).unwrap();

    assert_eq!(stats.files_processed, 4);
    assert_eq!(stats.structured_hits, 2); // two JSON files
    assert_eq!(stats.scanner_fallback, 2); // two plain text files

    let originals = [
        "alice@corp.com",
        "bob@corp.com",
        "carol@corp.com",
        "dave@corp.com",
    ];
    let mut archive = tar::Archive::new(&output[..]);
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut content = String::new();
        e.read_to_string(&mut content).unwrap();
        for orig in &originals {
            assert!(!content.contains(orig), "original secret leaked");
        }
    }
}

// -- Nested archive tests -----------------------------------------------

#[test]
fn tar_in_tar_secrets_sanitized() {
    // Build inner tar with a secret.
    let inner_tar = build_test_tar(&[("inner.txt", b"alice@corp.com")]);

    // Embed the inner tar as an entry in the outer tar.
    let outer_tar = build_test_tar(&[("nested.tar", &inner_tar)]);

    let proc = make_archive_processor();
    let mut output = Vec::new();
    let stats = proc.process_tar(&outer_tar[..], &mut output).unwrap();

    assert_eq!(stats.nested_archives, 1);

    // Unpack the outer tar and read the inner tar's content.
    let mut outer = tar::Archive::new(&output[..]);
    for entry in outer.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut inner_bytes = Vec::new();
        e.read_to_end(&mut inner_bytes).unwrap();
        let mut inner = tar::Archive::new(&inner_bytes[..]);
        for inner_entry in inner.entries().unwrap() {
            let mut ie = inner_entry.unwrap();
            let mut content = String::new();
            ie.read_to_string(&mut content).unwrap();
            assert!(
                !content.contains("alice@corp.com"),
                "secret survived nested tar"
            );
        }
    }
}

#[test]
fn zip_in_tar_secrets_sanitized() {
    let inner_zip = build_test_zip(&[("inner.txt", b"SUPERSECRET")]);
    let outer_tar = build_test_tar(&[("nested.zip", &inner_zip)]);

    let proc = make_archive_processor();
    let mut output = Vec::new();
    let stats = proc.process_tar(&outer_tar[..], &mut output).unwrap();

    assert_eq!(stats.nested_archives, 1);

    let mut outer = tar::Archive::new(&output[..]);
    for entry in outer.entries().unwrap() {
        let mut e = entry.unwrap();
        let mut zip_bytes = Vec::new();
        e.read_to_end(&mut zip_bytes).unwrap();
        let mut zip_out = zip::ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        for i in 0..zip_out.len() {
            let mut ze = zip_out.by_index(i).unwrap();
            let mut content = String::new();
            ze.read_to_string(&mut content).unwrap();
            assert!(
                !content.contains("SUPERSECRET"),
                "secret survived zip-in-tar"
            );
        }
    }
}

#[test]
fn zip_in_zip_secrets_sanitized() {
    let inner_zip = build_test_zip(&[("secret.txt", b"alice@corp.com")]);
    let outer_zip = build_test_zip(&[("nested.zip", &inner_zip)]);

    let proc = make_archive_processor();
    let reader = Cursor::new(outer_zip);
    let mut writer = Cursor::new(Vec::new());
    let stats = proc.process_zip(reader, &mut writer).unwrap();

    assert_eq!(stats.nested_archives, 1);

    let out_bytes = writer.into_inner();
    let mut outer = zip::ZipArchive::new(Cursor::new(out_bytes)).unwrap();
    let mut inner_bytes = Vec::new();
    outer
        .by_index(0)
        .unwrap()
        .read_to_end(&mut inner_bytes)
        .unwrap();
    let mut inner = zip::ZipArchive::new(Cursor::new(inner_bytes)).unwrap();
    let mut content = String::new();
    inner
        .by_index(0)
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert!(
        !content.contains("alice@corp.com"),
        "secret survived zip-in-zip"
    );
}

#[test]
fn nested_archive_depth_limit_returns_error() {
    // Build an archive nested max_depth + 1 levels deep.
    // Default max_depth is DEFAULT_ARCHIVE_DEPTH (5); use a proc with depth=1.
    let proc = make_archive_processor().with_max_depth(1);

    let innermost = build_test_tar(&[("file.txt", b"secret")]);
    let middle = build_test_tar(&[("inner.tar", &innermost)]);
    let outer = build_test_tar(&[("middle.tar", &middle)]);

    let mut output = Vec::new();
    let err = proc.process_tar(&outer[..], &mut output).unwrap_err();
    assert!(matches!(err, SanitizeError::RecursionDepthExceeded(_)));
}

#[test]
fn force_text_skips_structured_processor() {
    let proc = make_archive_processor().with_force_text(true);
    let tar_data = build_test_tar(&[("config.json", br#"{"email":"alice@corp.com"}"#)]);

    let mut output = Vec::new();
    let stats = proc.process_tar(&tar_data[..], &mut output).unwrap();

    // With force_text, JSON is scanned as plain text — no structured hit.
    assert_eq!(stats.scanner_fallback, 1);
    assert_eq!(stats.structured_hits, 0);
}
