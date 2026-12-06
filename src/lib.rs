//! # scour-secrets
//!
//! Deterministic, one-way data sanitization engine.
//!
//! This crate provides the core replacement infrastructure for replacing
//! sensitive values with category-aware, deterministic substitutes.
//! Replacements are **one-way only** — there is no key file, mapping
//! table, or restore mode. It is the foundation layer consumed by
//! higher-level streaming and CLI components.
//!
//! ## Key Components
//!
//! - [`category::Category`] — Classification of sensitive values (email,
//!   IP, name, etc.) that determines replacement format.
//! - [`generator::ReplacementGenerator`] — Trait abstracting replacement
//!   strategy (HMAC-deterministic or CSPRNG-random).
//! - [`strategy::Strategy`] — Pluggable replacement strategies that can
//!   be called **directly** without any mapping table.
//! - [`store::MappingStore`] — Optional thread-safe per-run dedup cache
//!   ensuring the same input always maps to the same output within a run.
//! - [`scanner::StreamScanner`] — Streaming regex scanner with chunk +
//!   overlap for bounded-memory processing.
//!
//! ## Concurrency Model
//!
//! The `MappingStore` uses `DashMap` (shard-level locking) for the forward
//! dedup cache. All types are `Send + Sync`.
//!
//! ## Example: Store-Level Replacement
//!
//! ```rust
//! use scour_secrets::Category;
//! use scour_secrets::HmacGenerator;
//! use scour_secrets::MappingStore;
//! use std::sync::Arc;
//!
//! // Create a deterministic generator with a fixed seed.
//! let generator = Arc::new(HmacGenerator::new([42u8; 32]));
//!
//! // Create the replacement store (optional capacity limit).
//! let store = MappingStore::new(generator, None);
//!
//! // Sanitize a value (one-way).
//! let sanitized = store.get_or_insert(&Category::Email, "alice@corp.com").unwrap();
//! assert!(sanitized.contains("@corp.com"));
//! assert_eq!(sanitized.len(), "alice@corp.com".len());
//!
//! // Same input → same output (per-run consistency).
//! let again = store.get_or_insert(&Category::Email, "alice@corp.com").unwrap();
//! assert_eq!(sanitized, again);
//! ```
//!
//! ## Example: Streaming Scanner
//!
//! ```rust
//! use scour_secrets::Category;
//! use scour_secrets::HmacGenerator;
//! use scour_secrets::{ScanConfig, ScanPattern, StreamScanner};
//! use scour_secrets::MappingStore;
//! use std::sync::Arc;
//!
//! // Build patterns.
//! let patterns = vec![
//!     ScanPattern::from_regex(r"alice@corp\.com", Category::Email, "alice_email").unwrap(),
//! ];
//!
//! // Store with deterministic generator.
//! let generator = Arc::new(HmacGenerator::new([42u8; 32]));
//! let store = Arc::new(MappingStore::new(generator, Some(1_000_000)));
//!
//! // Scanner with default chunk config.
//! let config = ScanConfig::new(1_048_576, 4096);
//! let scanner = StreamScanner::new(patterns, store, config).unwrap();
//!
//! // Scan bytes in-memory.
//! let input = b"Contact alice@corp.com for details.";
//! let (output, stats) = scanner.scan_bytes(input).unwrap();
//!
//! assert_eq!(stats.replacements_applied, 1);
//! assert_eq!(output.len(), input.len());
//! ```
//!
//! ## Example: Log Context Extraction
//!
//! After sanitizing, scan the output for error/warning keywords and capture
//! surrounding lines for LLM-friendly triage:
//!
//! ```rust
//! use scour_secrets::{extract_context, LogContextConfig};
//!
//! let sanitized = "INFO  request received\n\
//!                  ERROR disk full on /dev/sda1\n\
//!                  INFO  retrying mount\n\
//!                  WARN  filesystem degraded\n\
//!                  INFO  recovery complete";
//!
//! let config = LogContextConfig::new().with_context_lines(1);
//! let result = extract_context(sanitized, &config);
//!
//! // Two keyword hits: "error" and "warn".
//! assert_eq!(result.match_count, 2);
//!
//! // First match: ERROR line with one line of context on each side.
//! assert_eq!(result.matches[0].keyword, "error");
//! assert_eq!(result.matches[0].before, vec!["INFO  request received"]);
//! assert_eq!(result.matches[0].after,  vec!["INFO  retrying mount"]);
//! ```

// Crate-level lint configuration.
#![forbid(unsafe_code)]
#![warn(clippy::all, clippy::pedantic)]
// Allow specific pedantic lints that are too noisy for this crate.
#![allow(
    clippy::module_name_repetitions,
    clippy::missing_panics_doc,
    clippy::must_use_candidate, // We add #[must_use] manually on key APIs.
    clippy::uninlined_format_args,
    clippy::redundant_closure_for_method_calls,
    clippy::doc_markdown,
    clippy::similar_names
)]

mod allowlist;
mod atomic;
mod builtin_rules;
mod category;
mod entropy;
mod error;
mod generator;
mod llm;
mod log_context;
mod pipeline;
mod processor;
mod report;
mod scanner;
mod secrets;
mod store;
mod strategy;
mod strip_values;

// The public API: everything a library user needs is re-exported here.
// The modules themselves are private, so their layout can change freely.
pub use allowlist::{AllowlistMatcher, AllowlistResult};
pub use atomic::{atomic_write, atomic_write_private, AtomicFileWriter};
pub use builtin_rules::builtin_detector_entries;
pub use category::Category;
pub use entropy::{entropy_scan_bytes, EntropyCharset, EntropyConfig};
pub use error::{Result, SanitizeError};
pub use generator::{HmacGenerator, LengthPolicy, RandomGenerator, ReplacementGenerator};
pub use llm::{
    format_llm_prompt, format_llm_prompt_reference, resolve_llm_template, LlmEntry, LlmPathEntry,
    PROMPT_PREAMBLE, TEMPLATE_REVIEW_CONFIG, TEMPLATE_REVIEW_SECURITY, TEMPLATE_TROUBLESHOOT,
};
pub use log_context::{
    extract_context, extract_context_reader, LogContextConfig, LogContextMatch, LogContextResult,
    DEFAULT_CONTEXT_LINES, DEFAULT_KEYWORDS, DEFAULT_MAX_MATCHES,
};
pub use pipeline::{ContentPipeline, StructuredOutput};
#[cfg(feature = "archive")]
pub use processor::archive::{
    ArchiveFilter, ArchiveFormat, ArchiveProcessor, ArchiveProgress, ArchiveStats, EntryCallback,
};
pub use processor::limits::DEFAULT_ARCHIVE_DEPTH;
pub use processor::{
    FieldNameSignal, FieldRule, FileTypeProfile, Processor, ProcessorRegistry, Replacement,
    SiblingPredicate, DEFAULT_FIELD_SIGNAL_THRESHOLD,
};
pub use report::{
    rfc3339_utc, FileReport, MatchLocationsResult, ReportBuilder, ReportMetadata, ReportSummary,
    SanitizeReport, REPORT_SCHEMA_VERSION,
};
pub use scanner::{
    MatchLocation, ScanConfig, ScanPattern, ScanProgress, ScanStats, SecretsLoadResult,
    StreamScanner,
};
pub use secrets::{
    decrypt_secrets, encrypt_secrets, entries_to_patterns, load_secrets_auto, looks_encrypted,
    parse_category, parse_secrets, serialize_secrets, AutoLoadedSecrets, PatternCompileResult,
    SecretEntry, SecretsFormat,
};
pub use store::{MappedValues, MappingStore, StoreSnapshot};
pub use strategy::{
    CategoryAwareStrategy, EntropyMode, FakeIp, HmacHash, PreserveLength, RandomString, RandomUuid,
    Strategy, StrategyGenerator,
};
pub use strip_values::strip_values_from_text;

/// Items the `scour-secrets` binary, tests and fuzz targets share with the
/// library. Not part of the public API: no SemVer guarantees, may change
/// or disappear in any release.
#[doc(hidden)]
pub mod __internal {
    pub use crate::builtin_rules::private_key_entries;
    pub use crate::entropy::{merge_entropy_counts, shannon_entropy, ENTROPY_DELIMITERS};
    pub use crate::generator::DETERMINISTIC_MIN_SAME_LENGTH;
    pub use crate::pipeline::{record_field_edits, DISCOVERED_LABEL_PREFIX};
    #[cfg(feature = "structured")]
    pub use crate::processor::{csv_proc::CsvProcessor, xml_proc::XmlProcessor};
    pub use crate::processor::{
        env_proc::EnvProcessor, ini_proc::IniProcessor, json_proc::JsonProcessor,
        key_value::KeyValueProcessor, toml_proc::TomlProcessor, yaml_proc::YamlProcessor,
    };
    pub use crate::scanner::{literal_seed_acceptable, MIN_DISCOVERED_LITERAL_LEN};
    pub use crate::secrets::{
        derive_key_argon2, extract_allow_patterns, load_encrypted_secrets, load_plaintext_secrets,
        parse_category, PatternCompileResult,
    };
    pub use crate::store::record_mapped;
}
