//! Tool argument and result types. The doc comments become the JSON Schema
//! descriptions the client (and the model driving it) reads.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Match kind of an inline pattern.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum InlineKind {
    Regex,
    Literal,
    Allow,
}

/// An inline pattern, written to a temporary secrets file for the call.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub(crate) struct InlinePattern {
    /// Human-readable label for this pattern.
    pub(crate) name: String,
    /// Regular expression (or literal string when kind is "literal"). For kind
    /// "allow", supports exact strings and * glob wildcards.
    pub(crate) pattern: String,
    /// Replacement category. Required when kind is "regex" or "literal";
    /// ignored (and may be omitted) when kind is "allow". Built-in: "email",
    /// "name", "phone", "ipv4", "ipv6", "hostname", "mac_address", "uuid",
    /// "jwt", "auth_token", "credit_card", "ssn", "container_id",
    /// "file_path", "windows_sid", "url", "aws_arn", "azure_resource_id".
    /// Use "custom:<tag>" for anything else.
    #[serde(default)]
    pub(crate) category: Option<String>,
    /// Match kind: "literal" (default) for exact string matching, "regex"
    /// for regular expression matching, or "allow" to pass the value through
    /// unchanged without replacement or recording.
    #[serde(default)]
    pub(crate) kind: Option<InlineKind>,
}

/// Input format, overriding file-extension detection.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
pub(crate) enum Format {
    #[serde(rename = "text")]
    Text,
    #[serde(rename = "json")]
    Json,
    #[serde(rename = "jsonl")]
    Jsonl,
    #[serde(rename = "ndjson")]
    Ndjson,
    #[serde(rename = "yaml")]
    Yaml,
    #[serde(rename = "yml")]
    Yml,
    #[serde(rename = "xml")]
    Xml,
    #[serde(rename = "csv")]
    Csv,
    #[serde(rename = "tsv")]
    Tsv,
    #[serde(rename = "key-value")]
    KeyValue,
    #[serde(rename = "toml")]
    Toml,
    #[serde(rename = "env")]
    Env,
    #[serde(rename = "ini")]
    Ini,
    #[serde(rename = "log")]
    Log,
}

impl Format {
    pub(crate) fn flag_value(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Ndjson => "ndjson",
            Self::Yaml => "yaml",
            Self::Yml => "yml",
            Self::Xml => "xml",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::KeyValue => "key-value",
            Self::Toml => "toml",
            Self::Env => "env",
            Self::Ini => "ini",
            Self::Log => "log",
        }
    }
}

/// Per-archive entry filter.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub(crate) struct ArchiveFilterParam {
    /// Path to the archive file this filter applies to. Must match exactly
    /// how the path appears in `files`.
    pub(crate) path: String,
    /// Glob patterns for archive entries to include. Only entries matching
    /// at least one pattern are processed. Directory prefixes end with '/'
    /// (e.g. 'logs/'). Equivalent to the CLI --only flag.
    #[serde(default)]
    pub(crate) only: Vec<String>,
    /// Glob patterns for archive entries to exclude. Matched entries are
    /// skipped entirely. Equivalent to the CLI --exclude flag.
    #[serde(default)]
    pub(crate) exclude: Vec<String>,
}

/// Report format.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ReportFormat {
    Json,
    Sarif,
    Html,
}

impl ReportFormat {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Html => "html",
        }
    }
}

/// Arguments of the `sanitize` tool.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub(crate) struct SanitizeParams {
    /// Inline text content to sanitize. Only use this when you already have
    /// the text in your context and there is no file path available. If you
    /// have a file path, use `files` instead — it is safer, handles binary
    /// and archive formats correctly, and avoids loading raw bytes into the
    /// LLM context. Mutually exclusive with `files`. Either this or `files`
    /// must be provided.
    pub(crate) content: Option<String>,
    /// PREFERRED: one or more file paths to sanitize (absolute or relative).
    /// Use this whenever a file path is available instead of reading the
    /// file and passing its content inline. Accepts plain files, archives
    /// (.zip, .tar.gz, etc.), or a mix. Archives are extracted and sanitized
    /// recursively; the sanitized archive is written next to its input (or
    /// into `output_dir` when given) and its path is reported in the result.
    /// Use `archive_filters` to restrict which entries inside an archive are
    /// processed. Mutually exclusive with `content`. Raw file content never
    /// enters the LLM context — the sanitize engine processes files directly.
    pub(crate) files: Option<Vec<String>>,
    /// Write the sanitized output directly to this file path. The sanitized
    /// content is NOT returned in the response — only the output path and
    /// byte size are reported. Mirrors `scour-secrets <input> -o <file>`.
    /// Valid for a single `files` entry or `content` input. Mutually
    /// exclusive with `output_dir`.
    pub(crate) output_file: Option<String>,
    /// Write sanitized outputs directly into this directory. The sanitized
    /// content is NOT returned in the response — only the output paths are
    /// reported. Mirrors `scour-secrets <inputs> -o <dir>`. Valid for any
    /// number of `files` inputs or `content` input. The directory is created
    /// if it does not exist. Mutually exclusive with `output_file`.
    pub(crate) output_dir: Option<String>,
    /// Per-archive entry filters. Each entry pairs an archive path (must
    /// match exactly what appears in `files`) with --only and/or --exclude
    /// glob patterns. Non-archive paths in `files` are unaffected.
    pub(crate) archive_filters: Vec<ArchiveFilterParam>,
    /// Customer or tenant namespace for operator/multi-tenant deployments
    /// where each customer or environment has its own pre-configured secrets
    /// file. Resolves secrets, profile, and password from
    /// $SCOUR_SECRETS_SECRETS_DIR/{namespace}/. Takes priority over
    /// secrets_file and patterns. Must be alphanumeric with
    /// hyphens/underscores only. Requires SCOUR_SECRETS_SECRETS_DIR to be set.
    pub(crate) namespace: Option<String>,
    /// Optional seed string for deterministic replacements. Same seed → same
    /// replacements across calls on the same input. Without a seed,
    /// replacements are randomised per call. Treat the seed as a secret — it
    /// makes the token mapping predictable, which could allow reconstruction
    /// of original values if the seed is leaked.
    pub(crate) seed: Option<String>,
    /// Inline regex/literal/allow patterns. Ignored when secrets_file is
    /// supplied. Use kind: 'allow' entries to pass specific values through
    /// unchanged.
    pub(crate) patterns: Vec<InlinePattern>,
    /// Path to a JSON/TOML/YAML secrets file. Takes priority over patterns.
    pub(crate) secrets_file: Option<String>,
    /// Path to a field-level profile YAML/JSON file defining which
    /// structured fields to sanitize.
    pub(crate) profile: Option<String>,
    /// Built-in app bundle names to load (e.g. ['gitlab', 'nginx']). Each
    /// bundle adds app-specific secrets patterns and a structured field
    /// profile. Additive with secrets_file and profile.
    pub(crate) app: Vec<String>,
    /// Values to pass through unchanged (not replaced, not recorded in the
    /// mapping store). Supports exact strings, * glob patterns, and
    /// regex:<pattern> for full regex matching — e.g. 'localhost',
    /// '*.internal', '192.168.1.*', 'regex:^10\\.[0-9]+\\.[0-9]+\\.[0-9]+'.
    pub(crate) allow: Vec<String>,
    /// Force input format, overriding file-extension detection. Required
    /// when the content type cannot be inferred from a filename. When used
    /// with `files`, applies to every file in the list — only set this when
    /// all inputs are the same format. Aliases: `yml` = `yaml`, `ndjson` =
    /// `jsonl`, `tsv` = `csv` with tab delimiter.
    pub(crate) format: Option<Format>,
    /// When true, scan the sanitized output for error/warning keywords and
    /// return a structured log context report alongside the sanitized
    /// content. Response becomes { content, report } instead of plain text.
    pub(crate) extract_context: bool,
    /// Lines of context to capture before and after each keyword match.
    /// Default: 10.
    pub(crate) context_lines: Option<u32>,
    /// Additional keywords to flag. Merged with built-in defaults (error,
    /// failure, warning, warn, fatal, exception, critical) unless
    /// context_keywords_replace is true. Only used when extract_context is
    /// true.
    pub(crate) context_keywords: Vec<String>,
    /// When true, context_keywords replaces the built-in default keyword
    /// list entirely instead of being merged with it.
    pub(crate) context_keywords_replace: bool,
    /// Maximum keyword matches to capture per file. Matches beyond this are
    /// dropped and truncated is set true in the report. Default: 50.
    #[schemars(range(min = 1))]
    pub(crate) max_context_matches: Option<u32>,
    /// When true, keyword matching is case-sensitive. Default: false.
    pub(crate) context_case_sensitive: bool,
    /// Format the sanitized output as an LLM-ready prompt and return it
    /// instead of raw sanitized bytes. Built-in templates: 'troubleshoot'
    /// (incident triage), 'review-config' (configuration audit),
    /// 'review-security' (security posture review). Pass a relative path for
    /// a custom template file. Combine with extract_context to include
    /// notable log events in the prompt. With `files` input the prompt
    /// references sanitized files on disk; they are written to `output_dir`
    /// when given, otherwise next to the first input file. The same
    /// templates are also offered as MCP prompts.
    pub(crate) llm_template: Option<String>,
    /// Bypass all structured processors (JSON, YAML, XML, TOML, etc.) and run
    /// only the streaming scanner on every file. Use when format is uncertain
    /// or when guaranteed full-byte pattern coverage is required.
    pub(crate) force_text: bool,
    /// Process binary entries inside archives (default: skip).
    pub(crate) include_binary: bool,
    /// Also walk hidden files and directories (names starting with '.').
    pub(crate) hidden: bool,
    /// Glob patterns for paths to exclude from processing. Matched relative
    /// to the input; patterns without '/' also match the basename. When both
    /// exclude_path and include_path match a file, exclusion wins.
    pub(crate) exclude_path: Vec<String>,
    /// Glob patterns for paths to include during directory walks. Only files
    /// matching at least one pattern are processed. Patterns without '/'
    /// also match the bare filename. Has no effect on explicitly named file
    /// arguments or archive entries.
    pub(crate) include_path: Vec<String>,
    /// Shannon entropy threshold for high-entropy token detection (0–8 bits
    /// per character). Typical secrets sit above 4.5; random UUIDs sit around
    /// 3.8. Only applied when no secrets entry with kind: entropy exists.
    #[schemars(range(min = 0.0, max = 8.0))]
    pub(crate) entropy_threshold: Option<f64>,
    /// Maximum nesting depth for recursive archive processing (default 5, or
    /// SCOUR_SECRETS_MCP_MAX_ARCHIVE_DEPTH).
    #[schemars(range(min = 1, max = 10))]
    pub(crate) max_archive_depth: Option<u32>,
    /// When true, also generate a scan report alongside the sanitized output.
    /// The response becomes { content/results, report } instead of plain
    /// text.
    pub(crate) report: bool,
    /// Output format for the report (requires report: true). json (default);
    /// sarif: SARIF 2.1.0; html: self-contained human-readable summary.
    pub(crate) report_format: Option<ReportFormat>,
    /// Abort on the first processing error instead of skipping and
    /// continuing.
    pub(crate) strict: bool,
    /// Disable structured handoff: literals discovered by the
    /// structured/profile pass are NOT written back into the secrets file (or
    /// materialized app copy) for future runs. Set true for a call that must
    /// not mutate any pattern file.
    pub(crate) no_structured_handoff: bool,
}

/// Arguments of the `scan` tool.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub(crate) struct ScanParams {
    /// Inline text content to scan. Only use this when there is no file path
    /// available. Mutually exclusive with `files`. Either this or `files`
    /// must be provided.
    pub(crate) content: Option<String>,
    /// PREFERRED: one or more file paths to scan (absolute or relative).
    /// Accepts plain files, archives, or a mix. Mutually exclusive with
    /// `content`.
    pub(crate) files: Option<Vec<String>>,
    /// Per-archive entry filters applied during scanning. Same semantics as
    /// on the sanitize tool.
    pub(crate) archive_filters: Vec<ArchiveFilterParam>,
    /// Customer or tenant namespace; see the sanitize tool.
    pub(crate) namespace: Option<String>,
    /// Inline regex/literal/allow patterns to scan for. Use kind: 'allow'
    /// entries to suppress known-safe values from the report.
    pub(crate) patterns: Vec<InlinePattern>,
    /// Path to a secrets file. Takes priority over patterns.
    pub(crate) secrets_file: Option<String>,
    /// Path to a field-level profile YAML/JSON file. Overrides the namespace
    /// profile when both are present.
    pub(crate) profile: Option<String>,
    /// Built-in app bundle names to load (e.g. ['gitlab', 'nginx']). Call
    /// list_apps to see all available names.
    pub(crate) app: Vec<String>,
    /// Values to exclude from the scan report. Supports exact strings, *
    /// glob patterns, and regex:<pattern>. Use test_allowlist to verify
    /// patterns before applying them.
    pub(crate) allow: Vec<String>,
    /// Force input format, overriding file-extension detection.
    pub(crate) format: Option<Format>,
    /// When true, the response is { secrets_detected, report }: a yes/no for
    /// security-gate workflows.
    pub(crate) fail_on_match: bool,
    /// Bypass all structured processors and run only the streaming scanner.
    pub(crate) force_text: bool,
    /// Process binary entries inside archives (default: skip).
    pub(crate) include_binary: bool,
    /// Also walk hidden files and directories.
    pub(crate) hidden: bool,
    /// Glob patterns for paths to exclude from scanning.
    pub(crate) exclude_path: Vec<String>,
    /// Glob patterns for paths to include during directory walks.
    pub(crate) include_path: Vec<String>,
    /// Shannon entropy threshold for high-entropy token detection (0–8).
    #[schemars(range(min = 0.0, max = 8.0))]
    pub(crate) entropy_threshold: Option<f64>,
    /// Maximum nesting depth for recursive archive processing.
    #[schemars(range(min = 1, max = 10))]
    pub(crate) max_archive_depth: Option<u32>,
    /// Abort on the first processing error instead of skipping and
    /// continuing.
    pub(crate) strict: bool,
}

/// Arguments of the `strip_config_values` tool.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub(crate) struct StripParams {
    /// Inline configuration content to strip values from. Mutually exclusive
    /// with `files`. Either this or `files` must be provided.
    pub(crate) content: Option<String>,
    /// One or more paths to strip values from (absolute or relative).
    pub(crate) files: Option<Vec<String>>,
    /// Key-value delimiter (default: "=").
    #[schemars(length(max = 10))]
    pub(crate) delimiter: Option<String>,
    /// Comment prefix (default: "#").
    #[schemars(length(max = 20))]
    pub(crate) comment_prefix: Option<String>,
}

/// Arguments of the `test_allowlist` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct TestAllowlistParams {
    /// Allowlist patterns to test. Supports exact strings, * glob wildcards,
    /// and regex:<pattern> — e.g. 'localhost', '*.internal', '192.168.1.*'.
    #[schemars(length(min = 1))]
    pub(crate) patterns: Vec<String>,
    /// Values to test against the patterns.
    #[schemars(length(min = 1))]
    pub(crate) values: Vec<String>,
}

/// Secrets-file preset.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Preset {
    Balanced,
    Aggressive,
    Generic,
    Web,
    K8s,
    Database,
    Aws,
}

impl Preset {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
            Self::Generic => "generic",
            Self::Web => "web",
            Self::K8s => "k8s",
            Self::Database => "database",
            Self::Aws => "aws",
        }
    }
}

/// Arguments of the `init` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct InitParams {
    /// Relative path where the secrets YAML file should be written (e.g.
    /// 'secrets.yaml' or 'config/secrets.yaml').
    pub(crate) output_path: String,
    /// Pattern preset. balanced (default — mirrors the built-in runtime
    /// detection set), aggressive (balanced + entropy/bearer/container-ID),
    /// generic (minimal), web, k8s, database, aws.
    #[serde(default)]
    pub(crate) preset: Option<Preset>,
    /// Overwrite the file if it already exists. Defaults to false.
    #[serde(default)]
    pub(crate) overwrite: bool,
}

/// Arguments of the `test_pattern` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct TestPatternParams {
    /// Synthetic or anonymised values to test against the active patterns.
    /// These are returned verbatim in the response — never pass real
    /// secrets here.
    #[schemars(length(min = 1))]
    pub(crate) values: Vec<String>,
    /// Path to a secrets YAML/JSON/TOML file. Takes priority over patterns.
    #[serde(default)]
    pub(crate) secrets_file: Option<String>,
    /// Built-in app bundle names to load (e.g. ['gitlab', 'nginx']).
    #[serde(default)]
    pub(crate) app: Vec<String>,
    /// Inline patterns to test against. Ignored when secrets_file is
    /// supplied.
    #[serde(default)]
    pub(crate) patterns: Vec<InlinePattern>,
    /// Customer or tenant namespace; see the sanitize tool. Cannot be
    /// combined with secrets_file or patterns.
    #[serde(default)]
    pub(crate) namespace: Option<String>,
}

/// Match kind of a `build_secrets` entry.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum EntryKind {
    Literal,
    Regex,
    Entropy,
}

impl EntryKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Regex => "regex",
            Self::Entropy => "entropy",
        }
    }
}

/// One `build_secrets` entry.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct BuildEntry {
    /// Human-readable name shown in reports.
    pub(crate) label: String,
    /// The literal string or regex pattern to match.
    pub(crate) pattern: String,
    /// 'literal' (default) for exact strings, 'regex' for patterns,
    /// 'entropy' for high-entropy token detection.
    #[serde(default)]
    pub(crate) kind: Option<EntryKind>,
    /// Replacement category. Required for regex/literal. Built-in: email,
    /// name, ipv4, ipv6, hostname, uuid, jwt, auth_token, url, aws_arn,
    /// custom:<tag>.
    #[serde(default)]
    pub(crate) category: Option<String>,
}

/// Arguments of the `build_secrets` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct BuildSecretsParams {
    /// Relative path where the secrets YAML file should be written.
    pub(crate) output_path: String,
    /// Specific patterns to include, appended after the preset's patterns.
    #[serde(default)]
    pub(crate) entries: Vec<BuildEntry>,
    /// Start from this built-in template (balanced is the recommended
    /// starting point). Omit to create a file with only your entries.
    #[serde(default)]
    pub(crate) preset: Option<Preset>,
    /// Overwrite the file if it already exists. Defaults to false.
    #[serde(default)]
    pub(crate) overwrite: bool,
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// One sanitized input in files mode.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct FileResult {
    /// The input path as passed in `files`.
    pub(crate) input: String,
    /// The sanitized output's file name.
    pub(crate) file: String,
    /// Full output path, when the output was written to disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output: Option<String>,
    /// Sanitized text (absent when written to disk).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<String>,
    /// True when the output is a binary archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) binary: Option<bool>,
    /// Byte size of an output written to disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) size: Option<u64>,
    /// True when the output was written to disk instead of returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) written: Option<bool>,
}

/// Result of the `sanitize` tool.
#[derive(Debug, Default, Serialize, JsonSchema)]
pub(crate) struct SanitizeOutput {
    /// Sanitized text (inline `content` input), or the formatted prompt when
    /// `llm_template` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<String>,
    /// One entry per `files` input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) results: Option<Vec<FileResult>>,
    /// Output path when inline content was written to `output_file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output: Option<String>,
    /// Byte size of that output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) size: Option<u64>,
    /// True when inline content was written to disk instead of returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) written: Option<bool>,
    /// The report (JSON or SARIF object, or an HTML string) when `report` or
    /// `extract_context` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) report: Option<Value>,
}

/// One entry of `list_processors`.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct ProcessorInfo {
    pub(crate) name: &'static str,
    /// Value for the `format` parameter.
    pub(crate) format_flag: &'static str,
    pub(crate) description: &'static str,
}

/// Result of `list_processors`.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct ProcessorList {
    pub(crate) processors: Vec<ProcessorInfo>,
    pub(crate) note: &'static str,
}

/// One entry of `list_templates`.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct TemplateInfo {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
}

/// Result of `list_templates`.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct TemplateList {
    pub(crate) templates: Vec<TemplateInfo>,
    pub(crate) note: &'static str,
}

/// Result of `init` and `build_secrets`.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct SecretsFileOutput {
    /// Path of the written secrets file.
    pub(crate) path: String,
    /// Preset it started from, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) preset: Option<&'static str>,
    /// Number of custom entries appended.
    pub(crate) custom_entries: usize,
    /// The file's content.
    pub(crate) content: String,
}
