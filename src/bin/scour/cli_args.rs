use crate::progress::ProgressMode;
use clap::{Parser, Subcommand, ValueEnum};
use scour_secrets::secrets::SecretsFormat;
use scour_secrets::{DEFAULT_ARCHIVE_DEPTH, DEFAULT_CONTEXT_LINES, DEFAULT_MAX_MATCHES};
use std::path::PathBuf;

pub(crate) const DEFAULT_MAX_STRUCTURED_FILE_SIZE: u64 = 256 * 1024 * 1024; // 256 MiB
pub(crate) const DEFAULT_PROGRESS_INTERVAL_MS: u64 = 200;

// ---------------------------------------------------------------------------
// Report format
// ---------------------------------------------------------------------------

/// Output format for `--report`.
#[derive(Debug, Clone, PartialEq, Default, clap::ValueEnum)]
pub(crate) enum ReportFormat {
    /// Structured JSON (default). Machine-readable.
    #[default]
    Json,
    /// SARIF 2.1.0. Consumed natively by GitHub Advanced Security,
    /// VS Code Problems panel, and most SIEM tooling.
    Sarif,
    /// Self-contained HTML. Human-readable summary with a per-file table.
    Html,
}

// ---------------------------------------------------------------------------
// Typed option values
// ---------------------------------------------------------------------------

/// Input format for `-f/--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum InputFormat {
    /// Plain text: streaming scanner only.
    Text,
    /// JSON.
    Json,
    /// JSON Lines (one object per line).
    #[value(alias = "ndjson")]
    Jsonl,
    /// YAML.
    #[value(alias = "yml")]
    Yaml,
    /// XML.
    Xml,
    /// Comma-separated values.
    Csv,
    /// Tab-separated values.
    Tsv,
    /// `key = value` / `key: value` lines.
    KeyValue,
    /// TOML.
    Toml,
    /// Dotenv (`KEY=value`).
    Env,
    /// INI.
    Ini,
    /// Log lines.
    Log,
}

impl InputFormat {
    /// File extension that routes content to this format's processor, or
    /// `None` for plain text.
    pub(crate) fn ext(self) -> Option<&'static str> {
        Some(match self {
            Self::Text => return None,
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Yaml => "yaml",
            Self::Xml => "xml",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::KeyValue => "conf",
            Self::Toml => "toml",
            Self::Env => "env",
            Self::Ini => "ini",
            Self::Log => "log",
        })
    }

    /// Whether `key: value` lines of this format use `:` as the delimiter.
    pub(crate) fn colon_delimited(self) -> bool {
        matches!(self, Self::Yaml | Self::Json | Self::Jsonl)
    }
}

/// Log output format for `--log-format` and the settings key `log_format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LogFormat {
    /// Compact human-readable lines.
    #[default]
    Human,
    /// One JSON object per line, for SIEM ingestion.
    Json,
}

/// Log level for `--log-level` and the settings key `log_level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LogLevel {
    /// No log output.
    Off,
    /// Errors only.
    Error,
    /// Warnings and errors.
    #[default]
    Warn,
    /// Progress information.
    Info,
    /// Debugging detail.
    Debug,
    /// Everything.
    Trace,
}

impl LogFormat {
    /// The value's command-line spelling.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Json => "json",
        }
    }
}

impl LogLevel {
    /// The `tracing` filter directive for this level.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

/// Deterministic one-way data sanitization tool.
///
/// Scans files and archives for sensitive data described in an encrypted
/// secrets file and replaces every match with a category-aware substitute.
/// Replacements are ONE-WAY — no mapping file is stored and there is no
/// restore mode.
///
/// Use `scour-secrets encrypt` / `scour-secrets decrypt` to manage encrypted secrets
/// files, or omit the subcommand to sanitize data.
#[derive(Parser, Debug)]
#[command(
    name = "scour-secrets",
    version,
    about = "One-way data sanitization tool",
    long_about = "Deterministic one-way data sanitization tool.\n\n\
        Scans files and archives for sensitive data described in a secrets file \
        (plaintext by default) and replaces every match with a category-aware substitute.\n\
        Replacements are ONE-WAY — no mapping file is stored and there is no \
        restore mode.\n\n\
        Use `scour-secrets encrypt` / `scour-secrets decrypt` to manage encrypted secrets files.",
    after_help = "\
EXAMPLES:\n  \
  scour-secrets data.log -s secrets.yaml\n  \
  scour-secrets data.log -s secrets.yaml -o clean.log\n  \
  grep \"error\" log.txt | scour-secrets -s secrets.yaml\n\n  \
  # Encrypted secrets:\n  \
  scour-secrets data.log -s s.enc --encrypted-secrets -p\n  \
  SCOUR_SECRETS_PASSWORD=hunter2 scour-secrets data.log -s s.enc --encrypted-secrets\n\n  \
  # Extract notable log events into a report:\n  \
  scour-secrets app.log -s secrets.yaml --extract-context\n  \
  scour-secrets app.log -s secrets.yaml --extract-context --context-keywords timeout,oomkilled\n\n  \
  # LLM prompt (file inputs write sanitized files to disk + list paths in prompt):\n  \
  scour-secrets app.log -s secrets.yaml --llm | pbcopy\n  \
  scour-secrets nginx.conf --app nginx --llm review-security\n  \
  scour-secrets logs/ -s s.yaml --llm review-security --output /tmp/sanitized/\n\n  \
  # Strip values to generate a profile template:\n  \
  scour-secrets gitlab.rb --strip-values -o gitlab.rb.template\n\nDOCS:\n  \
  https://docs.rs/scour-secrets"
)]
pub(crate) struct Cli {
    /// Subcommand: encrypt, decrypt, or omit for default sanitize mode.
    #[command(subcommand)]
    pub(crate) command: Option<SubCommand>,

    /// Path(s) to files or archives to sanitize. When omitted, reads
    /// from stdin. Use "-" to include stdin alongside file paths.
    #[arg(value_name = "INPUT")]
    pub(crate) input: Vec<PathBuf>,

    /// Progress off, set only by the settings-file key `no_progress`. There
    /// is no command-line flag: use `--progress off`.
    #[arg(skip)]
    pub(crate) no_progress: bool,

    /// Output path. For a single input stream, writes to this file.
    /// For multiple inputs, this is treated as an output directory.
    #[arg(
        help_heading = "Input and output",
        short = 'o',
        long,
        value_name = "FILE"
    )]
    pub(crate) output: Option<PathBuf>,

    /// Rewrite each input file with its sanitized version (each write is
    /// atomic and keeps the file's mode). Directories are rewritten file by
    /// file. Not with --output, --dry-run or stdin.
    #[arg(
        help_heading = "Input and output",
        long,
        conflicts_with_all = ["output", "dry_run"]
    )]
    pub(crate) in_place: bool,

    /// Force input format for stdin and for inputs that aren't otherwise
    /// typeable (e.g. an extensionless file). Required when reading structured
    /// data from stdin. A file whose own extension already maps to a structured
    /// format keeps that format, so this never forces an accompanying
    /// `.yaml`/`.csv`/… file to be misparsed as the stdin format.
    #[arg(
        help_heading = "Input and output",
        short = 'f',
        long,
        value_enum,
        value_name = "FMT"
    )]
    pub(crate) format: Option<InputFormat>,

    /// Scan and report matches without writing output.
    #[arg(help_heading = "Input and output", short = 'n', long)]
    pub(crate) dry_run: bool,

    /// Walk hidden files/directories during directory input (VCS dirs always skipped).
    #[arg(help_heading = "Input and output", long)]
    pub(crate) hidden: bool,

    /// Exclude paths matching GLOB. Repeatable. Merged with `.scour-secrets.toml` excludes.
    #[arg(
        help_heading = "Input and output",
        long,
        value_name = "GLOB",
        num_args = 1
    )]
    pub(crate) exclude_path: Vec<String>,

    /// Only process paths matching GLOB during directory walks. Exclusion wins on conflict.
    #[arg(
        help_heading = "Input and output",
        long,
        value_name = "GLOB",
        num_args = 1
    )]
    pub(crate) include_path: Vec<String>,

    /// Emit only keys/structure (no values). Useful for generating profile templates.
    #[arg(help_heading = "Input and output", long)]
    pub(crate) strip_values: bool,

    /// Key-value delimiter used by `--strip-values`. Defaults per input: `:` for
    /// YAML/JSON files (`.yaml`/`.yml`/`.json`/`.jsonl`, or `-f yaml`/`json`/`jsonl`),
    /// `=` otherwise. The run aborts if the delimiter never occurs in the input —
    /// stripping nothing would emit every value unchanged.
    #[arg(
        help_heading = "Input and output",
        long,
        value_name = "DELIM",
        requires = "strip_values"
    )]
    pub(crate) strip_delimiter: Option<String>,

    /// Comment-line prefix used by `--strip-values` (default: `#`).
    #[arg(
        help_heading = "Input and output",
        long,
        value_name = "PREFIX",
        default_value = "#",
        requires = "strip_values"
    )]
    pub(crate) strip_comment_prefix: String,

    /// Path to a secrets file. Plaintext JSON / YAML / TOML files are
    /// loaded directly by default. Use `--encrypted-secrets` to decrypt
    /// an AES-256-GCM encrypted file.
    #[arg(
        help_heading = "Secrets and keys",
        short = 's',
        long = "secrets-file",
        value_name = "FILE"
    )]
    pub(crate) secrets_file: Option<PathBuf>,

    /// File-type profile (JSON/YAML) for structured field sanitization. Requires --secrets-file.
    #[arg(
        help_heading = "Secrets and keys",
        long = "profile",
        value_name = "FILE"
    )]
    pub(crate) profile: Option<PathBuf>,

    /// Interactive password prompt for `--encrypted-secrets` (masked input).
    #[arg(help_heading = "Secrets and keys", short = 'p', long)]
    pub(crate) password: bool,

    /// Read decryption password from a file (must be 0600/0400). Requires `--encrypted-secrets`.
    #[arg(
        help_heading = "Secrets and keys",
        short = 'P',
        long = "password-file",
        value_name = "FILE"
    )]
    pub(crate) password_file: Option<PathBuf>,

    /// Treat the secrets file as AES-256-GCM encrypted (automatic for a `.enc`
    /// file). Requires a password via `-p`, `--password-file`, or
    /// `SCOUR_SECRETS_PASSWORD`.
    #[arg(help_heading = "Secrets and keys", long)]
    pub(crate) encrypted_secrets: bool,

    /// HMAC-deterministic replacements — identical inputs produce identical outputs across runs.
    ///
    /// Requires a key password (the HMAC key is derived from it via Argon2id over the
    /// seed salt): supply it with `-p`, `--password-file`, or `SCOUR_SECRETS_PASSWORD`;
    /// interactive runs prompt for it.
    #[arg(help_heading = "Secrets and keys", short = 'd', long)]
    pub(crate) deterministic: bool,

    /// File holding the deterministic seed salt (SHA-256-normalized, then used as
    /// the Argon2id seed salt).
    /// Overrides the per-install salt and the SCOUR_SECRETS_SEED_SALT env var. Share this
    /// file across machines to reproduce identical deterministic output for a team.
    #[arg(help_heading = "Secrets and keys", long, value_name = "PATH")]
    pub(crate) seed_salt_file: Option<PathBuf>,

    /// Draw each replacement's length independently of the original instead of
    /// preserving it. Output stays type-valid (a number stays digits, an email
    /// stays an email) but the length no longer leaks the original's length.
    /// Preserved substrings (email domain, file extension, ARN/Azure segments)
    /// are unaffected. Composes with `--deterministic`.
    #[arg(help_heading = "Secrets and keys", long)]
    pub(crate) randomize_length: bool,

    /// Suppress writing newly-discovered field values back to the secrets file.
    #[arg(help_heading = "Secrets and keys", long)]
    pub(crate) no_write_back: bool,

    /// Write newly-discovered values to this plaintext file instead of the
    /// secrets file, and load it as an additional pattern source when it
    /// exists. Keeps a shared (committed) secrets file immutable while each
    /// user accumulates discoveries in a local, gitignored overlay.
    #[arg(help_heading = "Secrets and keys", long, value_name = "PATH")]
    pub(crate) discovered_file: Option<PathBuf>,

    /// Abort on the first error instead of skipping and continuing.
    #[arg(help_heading = "Detection", long)]
    pub(crate) strict: bool,

    /// Disable automatic entropy-based flagging of sensitive-named fields (password, token, …).
    #[arg(help_heading = "Detection", long)]
    pub(crate) no_field_signal: bool,

    /// Do not add the built-in baseline detectors (email, IP, UUID, home path, common tokens).
    /// These are composed under the app/profile rules by default; pass this for app-only precision.
    #[arg(help_heading = "Detection", long)]
    pub(crate) no_baseline: bool,

    /// Process entries that appear to be binary data (default: skip).
    #[arg(help_heading = "Detection", long)]
    pub(crate) include_binary: bool,

    /// Flag high-entropy tokens ≥ THRESHOLD bits/char (e.g. 4.5). Off by default.
    #[arg(help_heading = "Detection", long, value_name = "THRESHOLD")]
    pub(crate) entropy_threshold: Option<f64>,

    /// Skip structured processors; scan every byte with the streaming scanner only.
    #[arg(help_heading = "Detection", long)]
    pub(crate) force_text: bool,

    /// Load built-in patterns/profiles for an app (comma-separated). Run `scour-secrets apps` for names.
    #[arg(
        help_heading = "Detection",
        long,
        value_delimiter = ',',
        value_name = "APPS"
    )]
    pub(crate) app: Vec<String>,

    /// Allow a value unchanged. Supports exact, glob (`*`), or `regex:` prefix. Repeatable.
    #[arg(help_heading = "Detection", long = "allow", value_name = "PATTERN")]
    pub(crate) allow: Vec<String>,

    /// Add one-off literal or regex patterns for this run only (comma-separated).
    /// Prefix with `regex:` for a regex pattern; bare values are treated as literals.
    /// Repeatable. Every comma splits, so put a literal that contains a comma in a secrets file.
    /// Replacements use the auth_token format (__SANITIZED_…__) regardless of value shape.
    /// Example: --extra-pattern "tok-abc123,regex:sk-[A-Za-z0-9]{40}"
    #[arg(
        help_heading = "Detection",
        long,
        value_delimiter = ',',
        value_name = "PATTERN"
    )]
    pub(crate) extra_pattern: Vec<String>,

    /// Exit 2 if any matches are found. Useful in CI to fail on detected secrets.
    #[arg(help_heading = "Reports", long)]
    pub(crate) fail_on_match: bool,

    /// Write a report to PATH (auto-derived when omitted). See --report-format.
    #[arg(help_heading = "Reports", short = 'r', long, value_name = "PATH")]
    pub(crate) report: Option<Option<PathBuf>>,

    /// Report format: json (default), sarif, or html.
    #[arg(
        help_heading = "Reports",
        long,
        value_name = "FORMAT",
        default_value = "json",
        hide_possible_values = true
    )]
    pub(crate) report_format: ReportFormat,

    /// Write per-file findings as NDJSON to PATH (stdout when omitted). Compatible with `jq` / SIEMs.
    #[arg(help_heading = "Reports", long, value_name = "PATH", num_args = 0..=1, default_missing_value = "-")]
    pub(crate) findings: Option<PathBuf>,

    /// Max match locations recorded per file in the report (default: 500; 0 to disable).
    #[arg(
        help_heading = "Reports",
        long,
        value_name = "N",
        default_value_t = 500
    )]
    pub(crate) max_match_locations: usize,

    /// Extract error/warning lines with surrounding context into the report.
    #[arg(help_heading = "Context extraction", long)]
    pub(crate) extract_context: bool,

    /// Lines of context before and after each keyword match. Default: 10.
    #[arg(
        help_heading = "Context extraction",
        long,
        value_name = "N",
        default_value_t = 10
    )]
    pub(crate) context_lines: usize,

    /// Extra keywords for `--extract-context` (comma-separated, merged with built-ins).
    #[arg(
        help_heading = "Context extraction",
        long,
        value_name = "KEYWORDS",
        value_delimiter = ','
    )]
    pub(crate) context_keywords: Vec<String>,

    /// Use only `--context-keywords`; replace the built-in keyword list entirely.
    #[arg(help_heading = "Context extraction", long)]
    pub(crate) context_keywords_replace: bool,

    /// Max keyword matches per file for `--extract-context` (default: 50).
    #[arg(
        help_heading = "Context extraction",
        long,
        value_name = "N",
        default_value_t = 50
    )]
    pub(crate) max_context_matches: usize,

    /// Case-sensitive keyword matching for `--extract-context` (default: case-insensitive).
    #[arg(help_heading = "Context extraction", long)]
    pub(crate) context_case_sensitive: bool,

    /// Format sanitized output as an LLM-ready prompt on stdout.
    /// TEMPLATE: troubleshoot (default), review-config, review-security, or a path.
    /// File inputs write sanitized files to disk and list paths in the prompt.
    /// Stdin-only inputs embed content inline.
    #[arg(help_heading = "LLM", long, value_name = "TEMPLATE", default_missing_value = "troubleshoot", num_args = 0..=1)]
    pub(crate) llm: Option<String>,

    /// Send the --llm prompt to an OpenAI-compatible endpoint instead of printing to stdout.
    /// Requires --llm. Env: SCOUR_SECRETS_LLM_ENDPOINT.
    /// Example: http://localhost:11434/v1  (Ollama)
    #[arg(
        help_heading = "LLM",
        long,
        value_name = "URL",
        env = "SCOUR_SECRETS_LLM_ENDPOINT",
        requires = "llm"
    )]
    pub(crate) llm_endpoint: Option<String>,

    /// Model name for --llm-endpoint (e.g. phi4-mini, gpt-4o). Env: SCOUR_SECRETS_LLM_MODEL.
    #[arg(
        help_heading = "LLM",
        long,
        value_name = "MODEL",
        env = "SCOUR_SECRETS_LLM_MODEL",
        requires = "llm_endpoint"
    )]
    pub(crate) llm_model: Option<String>,

    /// Read the API key for --llm-endpoint from FILE (must be 0600/0400).
    /// Otherwise SCOUR_SECRETS_LLM_KEY is used. Local models (Ollama,
    /// LM Studio) accept any key and need neither.
    #[arg(
        help_heading = "LLM",
        long,
        value_name = "FILE",
        requires = "llm_endpoint"
    )]
    pub(crate) llm_key_file: Option<PathBuf>,

    /// Log output format (default: human).
    #[arg(help_heading = "Logging", long, value_enum, value_name = "FMT")]
    pub(crate) log_format: Option<LogFormat>,

    /// Log level (default: warn). Overrides SCOUR_SECRETS_LOG.
    #[arg(help_heading = "Logging", long, value_enum, value_name = "LEVEL")]
    pub(crate) log_level: Option<LogLevel>,

    /// Progress display mode: auto (default), on, or off.
    #[arg(help_heading = "Logging", long, value_enum, value_name = "MODE")]
    pub(crate) progress: Option<ProgressMode>,

    /// Suppress the post-run summary and all decorative stderr output.
    #[arg(help_heading = "Logging", long)]
    pub(crate) quiet: bool,

    /// Minimum interval between live progress refreshes.
    #[arg(help_heading = "Logging", long, value_name = "MS", default_value_t = DEFAULT_PROGRESS_INTERVAL_MS, hide = true)]
    pub(crate) progress_interval_ms: u64,

    /// Worker thread count (default: logical CPU count).
    #[arg(help_heading = "Performance", long, value_name = "N")]
    pub(crate) threads: Option<usize>,

    /// Chunk size in bytes for the streaming scanner (default: 1 MiB).
    #[arg(
        help_heading = "Performance",
        long,
        value_name = "BYTES",
        default_value_t = 1_048_576,
        hide = true
    )]
    pub(crate) chunk_size: usize,

    /// Maximum number of unique replacement mappings to keep in memory.
    /// Guards against memory exhaustion when inputs contain huge numbers
    /// of unique matches.  Use 0 for unlimited (not recommended).
    #[arg(
        help_heading = "Performance",
        long,
        value_name = "N",
        default_value_t = 10_000_000,
        hide = true
    )]
    pub(crate) max_mappings: usize,

    /// Maximum structured file size in bytes. Files exceeding this limit
    /// fall back to streaming scanner instead of structured processing.
    /// Prevents unbounded memory usage from large structured files (F-03 fix).
    #[arg(help_heading = "Performance", long, value_name = "BYTES", default_value_t = DEFAULT_MAX_STRUCTURED_FILE_SIZE, hide = true)]
    pub(crate) max_structured_size: u64,

    /// Maximum nesting depth for recursive archive processing.
    /// Nested archives (e.g. a .tar.gz inside a .zip) are extracted and
    /// sanitized recursively up to this depth. Exceeding the limit is an
    /// error. Maximum allowed value is 10 (each level may buffer up to
    /// 256 MiB).
    #[arg(help_heading = "Performance", long, value_name = "N", default_value_t = DEFAULT_ARCHIVE_DEPTH, hide = true)]
    pub(crate) max_archive_depth: u32,
}

impl Default for Cli {
    fn default() -> Self {
        Self {
            command: None,
            input: vec![],
            output: None,
            in_place: false,
            secrets_file: None,
            profile: None,
            password: false,
            password_file: None,
            encrypted_secrets: false,
            format: None,
            dry_run: false,
            fail_on_match: false,
            report: None,
            report_format: ReportFormat::Json,
            strict: false,
            deterministic: false,
            seed_salt_file: None,
            randomize_length: false,
            no_write_back: false,
            discovered_file: None,
            no_field_signal: false,
            no_baseline: false,
            include_binary: false,
            hidden: false,
            force_text: false,
            threads: None,
            chunk_size: 1_048_576,
            max_mappings: 10_000_000,
            max_structured_size: DEFAULT_MAX_STRUCTURED_FILE_SIZE,
            max_archive_depth: DEFAULT_ARCHIVE_DEPTH,
            log_format: None,
            log_level: None,
            progress: None,
            no_progress: false,
            quiet: false,
            progress_interval_ms: DEFAULT_PROGRESS_INTERVAL_MS,
            findings: None,
            extract_context: false,
            context_lines: DEFAULT_CONTEXT_LINES,
            context_keywords: vec![],
            context_keywords_replace: false,
            max_context_matches: DEFAULT_MAX_MATCHES,
            context_case_sensitive: false,
            max_match_locations: 500,
            strip_values: false,
            strip_delimiter: None,
            strip_comment_prefix: "#".to_string(),
            llm: None,
            llm_endpoint: None,
            llm_model: None,
            llm_key_file: None,
            app: vec![],
            allow: vec![],
            extra_pattern: vec![],
            exclude_path: vec![],
            include_path: vec![],
            entropy_threshold: None,
        }
    }
}

impl Cli {
    pub(crate) fn effective_progress_mode(&self) -> ProgressMode {
        if self.quiet {
            ProgressMode::Off
        } else if let Some(mode) = self.progress {
            mode
        } else if self.no_progress {
            ProgressMode::Off
        } else {
            ProgressMode::Auto
        }
    }

    pub(crate) fn effective_log_format(&self) -> LogFormat {
        self.log_format.unwrap_or_default()
    }

    pub(crate) fn effective_log_level(&self) -> LogLevel {
        self.log_level.unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand, Debug)]
pub(crate) enum SubCommand {
    /// Encrypt a plaintext secrets file for use with the sanitizer.
    ///
    /// Uses AES-256-GCM authenticated encryption with a key derived via
    /// Argon2id (19 MiB memory, 2 passes).
    #[command(after_help = "\
EXAMPLES:\n  \
  scour-secrets encrypt secrets.json secrets.json.enc --password  # prompts\n  \
  SCOUR_SECRETS_PASSWORD=hunter2 scour-secrets encrypt secrets.yaml secrets.yaml.enc\n  \
  scour-secrets encrypt secrets.toml secrets.toml.enc  # interactive prompt")]
    Encrypt(EncryptArgs),

    /// Decrypt an encrypted secrets file back to plaintext.
    ///
    /// Useful for editing secrets before re-encrypting.
    #[command(after_help = "\
EXAMPLES:\n  \
  scour-secrets decrypt secrets.json.enc secrets.json --password  # prompts\n  \
  scour-secrets decrypt secrets.enc out.yaml --password-file /run/secrets/pw")]
    Decrypt(DecryptArgs),

    /// Manage app bundles: list, add, remove, or show the user apps directory.
    ///
    /// Run `scour-secrets apps` with no subcommand to list all available bundles.
    #[command(name = "apps")]
    Apps(AppsArgs),

    /// Test which values match your allowlist patterns.
    ///
    /// Prints each value with a ✓ (matched) or ✗ (no match) and shows which
    /// pattern matched. Useful for verifying glob patterns before committing
    /// to a full sanitization run.
    #[command(
        name = "test-allow",
        after_help = "\
EXAMPLES:\n  \
  scour-secrets test-allow --allow '*.internal' db.internal github.com\n  \
  scour-secrets test-allow --allow localhost --allow '*.internal' --allow '192.168.1.*' db.internal 192.168.1.5 8.8.8.8\n  \
  scour-secrets test-allow --allow 'regex:^10\\.[0-9]+\\.[0-9]+\\.[0-9]+$' 10.0.0.1 192.168.1.1\n  \
  echo -e 'db.internal\\ngithub.com\\n192.168.1.5' | scour-secrets test-allow --allow '*.internal' --allow '192.168.1.*'\n  \
  scour-secrets test-allow --allow '*.internal' db.internal --json"
    )]
    TestAllow(TestAllowArgs),

    /// Generate a starter secrets-template YAML file for a given use case.
    ///
    /// Templates include commented-out examples and common patterns so
    /// support engineers, sysadmins, and DevOps teams can get started
    /// quickly before sending logs or configs to an LLM.
    #[command(after_help = "\
PRESETS\n  \
  balanced    All well-known token formats; matches the runtime defaults (default)\n  \
  aggressive  Balanced + entropy detection + broad token patterns\n  \
  generic     Minimal template: tokens, emails, IPs, hostnames\n  \
  web         Web-app logs: JWTs, sessions, emails, URLs\n  \
  k8s         Kubernetes configs: service-accounts, tokens, namespaces\n  \
  database    Database configs: passwords, connection strings, usernames\n  \
  aws         AWS: access keys, ARNs, account IDs\n\n\
EXAMPLES:\n  \
  scour-secrets template                     # balanced → secrets.template.balanced.yaml\n  \
  scour-secrets template aggressive          # aggressive preset\n  \
  scour-secrets template k8s -o k8s.yaml    # k8s preset with custom output path")]
    Template(TemplateArgs),

    /// Install a git hook that scans (or sanitizes) staged files before each commit.
    ///
    /// Detects husky and falls back to a raw .git/hooks/ script. Use --global
    /// to apply to every repository on this machine.
    ///
    /// The installed script is plain POSIX sh and can be inspected or edited
    /// directly. Remove it with --remove or by deleting the hook file.
    ///
    /// Run `scour-secrets init-hook` first to create the global settings file and
    /// install a hook in the current repository.
    #[command(
        name = "install-hook",
        after_help = "\
EXAMPLES:\n  \
  scour-secrets install-hook                              # scan with auto-loaded default secrets\n  \
  scour-secrets install-hook --app gitlab,kubernetes      # scan with app bundles\n  \
  scour-secrets install-hook -s secrets.yaml              # scan with custom secrets file\n  \
  scour-secrets install-hook --mode sanitize              # sanitize staged files in place\n  \
  scour-secrets install-hook --hook pre-push              # install a pre-push hook\n  \
  scour-secrets install-hook --global                     # apply to all repos on this machine\n  \
  scour-secrets install-hook --remove                     # remove the installed hook\n  \
  scour-secrets install-hook --dry-run                    # preview without writing"
    )]
    InstallHook(InstallHookArgs),

    /// Show the effective configuration that will be applied on the next run.
    ///
    /// Prints the paths and active values from `~/.config/scour-secrets/settings.yaml`
    /// and reports whether the default secrets file is present. Useful for
    /// debugging unexpected behaviour or verifying CI setup.
    #[command(name = "show-config")]
    ShowConfig,

    /// One-time repo setup: create the global settings file and install a git
    /// hook for the current repository.
    ///
    /// The settings file is written to ~/.config/scour-secrets/settings.yaml
    /// (or $XDG_CONFIG_HOME/scour-secrets/settings.yaml) and lets you set persistent
    /// flag defaults. The global secrets file is created automatically on the
    /// first plain `scour-secrets` run — no explicit setup needed.
    #[command(
        name = "init-hook",
        after_help = "\
EXAMPLES:\n  \
  scour-secrets init-hook                        # create settings file + pre-commit hook\n  \
  scour-secrets init-hook --mode sanitize        # hook sanitizes files in place\n  \
  scour-secrets init-hook --hook pre-push        # hook runs on push instead\n  \
  scour-secrets init-hook --global               # apply hook to all repos on this machine"
    )]
    InitHook(InitArgs),

    /// Scan files for secrets without modifying them. Exits 2 if any are found.
    ///
    /// Equivalent to running the default sanitize mode with --dry-run and
    /// --fail-on-match, but discoverable as a dedicated subcommand. Designed
    /// for CI pipelines where you want detection without rewriting files.
    #[command(after_help = "\
EXAMPLES:\n  \
  scour-secrets scan app.log -s secrets.yaml              # scan a log file\n  \
  scour-secrets scan ./logs/ -s secrets.yaml              # scan a directory\n  \
  scour-secrets scan app.log --app gitlab                 # scan using an app bundle\n  \
  scour-secrets scan . --exclude-path tests/fixtures/      # skip test fixtures\n  \
  git diff HEAD | scour-secrets scan                      # scan a patch from stdin\n  \
  scour-secrets scan app.log -s s.enc --encrypted-secrets -p  # encrypted secrets")]
    Scan(ScanArgs),

    /// Test whether secrets patterns match example values.
    ///
    /// Useful when authoring custom patterns in a secrets file. Provide one
    /// or more patterns (inline or from a file) and a set of example strings,
    /// and the tool reports exactly which pattern matched, the matched span,
    /// and the replacement category. Values can be positional arguments or
    /// piped via stdin.
    #[command(
        name = "test-pattern",
        after_help = "\
EXAMPLES:\n  \
  scour-secrets test-pattern --pattern 'ghp_[A-Za-z0-9_]{36}' 'ghp_abc123'\n  \
  scour-secrets test-pattern -s secrets.yaml 'my-secret-value' 'safe-value'\n  \
  scour-secrets test-pattern --app gitlab 'glpat-abc123'\n  \
  echo 'AKIA1234567890ABCDEF' | scour-secrets test-pattern --app aws\n  \
  scour-secrets test-pattern -s secrets.yaml --json 'value1' 'value2'"
    )]
    TestPattern(TestPatternArgs),

    /// Run the MCP (Model Context Protocol) server.
    ///
    /// Serves over stdio by default, which is how MCP clients such as Claude
    /// Code and Claude Desktop launch local servers. `--http` serves
    /// Streamable HTTP on 127.0.0.1 instead, behind a bearer token.
    #[cfg(feature = "mcp")]
    #[command(after_help = "\
EXAMPLES:\n  \
  scour-secrets mcp                     # stdio (configure your MCP client to run this)\n  \
  SCOUR_SECRETS_MCP_HTTP_TOKEN=... scour-secrets mcp --http        # http://127.0.0.1:6277/mcp\n  \
  SCOUR_SECRETS_MCP_HTTP_TOKEN=... scour-secrets mcp --http 8080\n\n\
See docs/mcp.md for the environment variables the server reads.")]
    Mcp(McpArgs),
}

#[derive(Parser, Debug)]
pub(crate) struct EncryptArgs {
    /// Path to plaintext secrets file (.json, .yaml, .yml, .toml).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,

    /// Path for encrypted output file (.enc).
    #[arg(value_name = "OUTPUT")]
    pub(crate) output: PathBuf,

    /// Prompt interactively for the encryption password. The password is
    /// never echoed. For non-interactive automation use --password-file or
    /// the SCOUR_SECRETS_PASSWORD environment variable instead.
    #[arg(short = 'p', long)]
    pub(crate) password: bool,

    /// Read the password from a file (must have 0600 or 0400 permissions).
    #[arg(short = 'P', long = "password-file", value_name = "FILE")]
    pub(crate) password_file: Option<PathBuf>,

    /// Force secrets file format (json, yaml, toml). Default: auto-detect from
    /// file extension.
    #[arg(long, value_parser = parse_format)]
    pub(crate) secrets_format: Option<SecretsFormat>,

    /// Parse the plaintext before encrypting and report any errors.
    /// Enabled by default; use --no-validate to skip.
    #[arg(long, overrides_with = "_no_validate", default_value_t = true)]
    pub(crate) validate: bool,

    /// Skip pre-encryption validation.
    #[arg(long = "no-validate", hide = true)]
    pub(crate) _no_validate: bool,
}

#[derive(Parser, Debug)]
pub(crate) struct DecryptArgs {
    /// Path to encrypted secrets file (.enc).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,

    /// Path for decrypted plaintext output.
    #[arg(value_name = "OUTPUT")]
    pub(crate) output: PathBuf,

    /// Prompt interactively for the decryption password. The password is
    /// never echoed. For non-interactive automation use --password-file or
    /// the SCOUR_SECRETS_PASSWORD environment variable instead.
    #[arg(short = 'p', long)]
    pub(crate) password: bool,

    /// Read the password from a file (must have 0600 or 0400 permissions).
    #[arg(short = 'P', long = "password-file", value_name = "FILE")]
    pub(crate) password_file: Option<PathBuf>,

    /// Validate decrypted content as secrets in this format (json, yaml,
    /// toml). If omitted, the raw decrypted bytes are written as-is.
    #[arg(long, value_parser = parse_format)]
    pub(crate) secrets_format: Option<SecretsFormat>,
}

fn parse_format(s: &str) -> Result<SecretsFormat, String> {
    match s {
        "json" => Ok(SecretsFormat::Json),
        "yaml" | "yml" => Ok(SecretsFormat::Yaml),
        "toml" => Ok(SecretsFormat::Toml),
        other => Err(format!(
            "unknown format '{}' (use json, yaml, or toml)",
            other
        )),
    }
}

/// Arguments for `scour-secrets mcp`.
#[cfg(feature = "mcp")]
#[derive(Parser, Debug)]
pub(crate) struct McpArgs {
    /// Serve Streamable HTTP on 127.0.0.1:PORT (default 6277) instead of
    /// stdio. Requires SCOUR_SECRETS_MCP_HTTP_TOKEN; clients send it as
    /// `Authorization: Bearer <token>`.
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "6277")]
    pub(crate) http: Option<u16>,
}

#[derive(Parser, Debug)]
pub(crate) struct TemplateArgs {
    /// Preset to generate. Choices: balanced (default), aggressive, generic, web, k8s, database, aws.
    #[arg(value_name = "PRESET", default_value = "balanced")]
    pub(crate) preset: String,

    /// Output path for the generated YAML template.
    ///
    /// Default: `secrets.template.<preset>.yaml`
    #[arg(long, short = 'o', value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,

    /// Overwrite the output file if it already exists.
    #[arg(long, short = 'f')]
    pub(crate) force: bool,
}

#[derive(Parser, Debug)]
pub(crate) struct TestAllowArgs {
    /// Allowlist patterns to test. Supports exact strings, * glob wildcards,
    /// and regex: prefix patterns. Repeatable.
    #[arg(long = "allow", value_name = "PATTERN", required = true)]
    pub(crate) allow: Vec<String>,

    /// Values to test against the patterns. If omitted, values are read from
    /// stdin one per line.
    #[arg(value_name = "VALUE")]
    pub(crate) values: Vec<String>,

    /// Output results as JSON instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Parser, Debug)]
pub(crate) struct ScanArgs {
    /// Files, directories, or archives to scan. Omit to read from stdin.
    /// Use "-" to include stdin alongside file paths.
    #[arg(value_name = "INPUT")]
    pub(crate) input: Vec<PathBuf>,

    /// Path to a secrets file (JSON / YAML / TOML, or encrypted with --encrypted-secrets).
    #[arg(short = 's', long = "secrets-file", value_name = "FILE")]
    pub(crate) secrets_file: Option<PathBuf>,

    /// Treat the secrets file as AES-256-GCM encrypted (automatic for a `.enc` file).
    #[arg(long)]
    pub(crate) encrypted_secrets: bool,

    /// Prompt interactively for the decryption password.
    #[arg(short = 'p', long)]
    pub(crate) password: bool,

    /// Read the decryption password from a file (must be 0600/0400).
    #[arg(short = 'P', long = "password-file", value_name = "FILE")]
    pub(crate) password_file: Option<PathBuf>,

    /// App bundle(s) to load. Comma-separated. Repeatable.
    #[arg(long, value_name = "APPS", value_delimiter = ',')]
    pub(crate) app: Vec<String>,

    /// Allow values through unchanged. Supports exact, glob (`*`), or `regex:` prefix. Repeatable.
    #[arg(long, value_name = "PATTERN")]
    pub(crate) allow: Vec<String>,

    /// Field-level profile for structured files.
    #[arg(long = "profile", value_name = "FILE")]
    pub(crate) profile: Option<PathBuf>,

    /// Also walk hidden files and directories (names starting with `.`).
    #[arg(long)]
    pub(crate) hidden: bool,

    /// Force the input format for stdin and for inputs that aren't otherwise
    /// typeable (e.g. an extensionless file). A file whose own extension maps
    /// to a structured format keeps that format.
    #[arg(short = 'f', long, value_enum, value_name = "FMT")]
    pub(crate) format: Option<InputFormat>,

    /// Do not add the built-in baseline detectors (email, IP, UUID, home path, common tokens).
    #[arg(long)]
    pub(crate) no_baseline: bool,

    /// Scan entries that appear to be binary data (default: skip).
    #[arg(long)]
    pub(crate) include_binary: bool,

    /// Skip structured processors; scan every byte with the streaming scanner only.
    #[arg(long)]
    pub(crate) force_text: bool,

    /// Exclude paths matching these glob patterns. A trailing `/` prunes the
    /// whole subtree. Merged with `exclude` in `.scour-secrets.toml`.
    #[arg(long, value_name = "GLOB", num_args = 1)]
    pub(crate) exclude_path: Vec<String>,

    /// Only scan files matching these glob patterns during directory walks.
    /// When both --include-path and --exclude-path match, exclusion wins.
    /// Has no effect on explicitly named file arguments.
    #[arg(long, value_name = "GLOB", num_args = 1)]
    pub(crate) include_path: Vec<String>,

    /// Write a report to PATH (auto-derived when omitted). See --report-format.
    #[arg(short = 'r', long, value_name = "PATH")]
    pub(crate) report: Option<Option<PathBuf>>,

    /// Output format for --report: json (default), sarif, or html.
    #[arg(long, value_name = "FORMAT", default_value = "json")]
    pub(crate) report_format: ReportFormat,

    /// Number of worker threads (default: auto-detect).
    #[arg(long, value_name = "N")]
    pub(crate) threads: Option<usize>,

    /// Log output format (default: human).
    #[arg(long, value_enum, value_name = "FMT")]
    pub(crate) log_format: Option<LogFormat>,

    /// Log level (default: warn). Overrides SCOUR_SECRETS_LOG.
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub(crate) log_level: Option<LogLevel>,

    /// Progress display mode: auto (default), on, or off.
    #[arg(long, value_enum, value_name = "MODE")]
    pub(crate) progress: Option<ProgressMode>,

    /// Suppress the post-run summary and all decorative stderr output.
    #[arg(long)]
    pub(crate) quiet: bool,

    /// Write per-file findings as NDJSON to PATH (stdout when omitted or `-`).
    /// One JSON object per file, plus a summary line. Writing to stdout
    /// implies --progress off.
    #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "-")]
    pub(crate) findings: Option<PathBuf>,

    /// Enable Shannon entropy detection with this threshold (bits/char, e.g. 4.5).
    #[arg(long, value_name = "THRESHOLD")]
    pub(crate) entropy_threshold: Option<f64>,
}

#[derive(Parser, Debug)]
pub(crate) struct TestPatternArgs {
    /// Inline regex pattern to test. Repeatable — multiple patterns are all
    /// tested and each match is attributed to its pattern. Cannot be combined
    /// with --secrets-file or --app when used alone, but all three sources
    /// are additive if provided together.
    #[arg(long = "pattern", short = 'e', value_name = "REGEX")]
    pub(crate) patterns: Vec<String>,

    /// Secrets file whose patterns to test (JSON / YAML / TOML).
    #[arg(short = 's', long = "secrets-file", value_name = "FILE")]
    pub(crate) secrets_file: Option<PathBuf>,

    /// App bundle(s) whose patterns to test. Comma-separated. Repeatable.
    #[arg(long, value_name = "APPS", value_delimiter = ',')]
    pub(crate) app: Vec<String>,

    /// Example values to test against the patterns. If omitted, values are
    /// read from stdin one per line.
    #[arg(value_name = "VALUE")]
    pub(crate) values: Vec<String>,

    /// Output results as JSON instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Parser, Debug)]
pub(crate) struct AppsArgs {
    #[command(subcommand)]
    pub(crate) command: Option<AppsSubCommand>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum AppsSubCommand {
    /// Refresh local copies of built-in app bundles from this binary.
    ///
    /// The first `--app <name>` run materializes the built-in bundle into the
    /// apps directory; from then on those files are the app. This command
    /// brings them back in sync with the version shipped in the binary:
    /// `profile.yaml` is replaced when it differs, and shipped `secrets.yaml`
    /// entries missing locally are appended — discovered literals and
    /// user-added entries are preserved.
    ///
    /// Without --yes, prints what would change and exits non-zero.
    /// User-defined apps (no built-in counterpart) are managed directly in
    /// the apps directory and are not touched.
    #[command(after_help = "\
EXAMPLES:\n  \
  scour-secrets apps update gitlab --yes\n  \
  scour-secrets apps update --all           # dry-run: show pending changes\n  \
  scour-secrets apps update --all --yes")]
    Update(AppsUpdateArgs),

    /// Print the user apps directory path.
    ///
    /// Apps are plain YAML (profile.yaml + secrets.yaml), one directory per
    /// app. Create, edit, or delete them here directly; a directory whose
    /// name matches a built-in app takes precedence over the built-in.
    Dir,
}

#[derive(Parser, Debug)]
pub(crate) struct AppsUpdateArgs {
    /// Names of the app bundles to update.
    #[arg(value_name = "NAME")]
    pub(crate) names: Vec<String>,

    /// Update every built-in app that has a local copy.
    #[arg(long, conflicts_with = "names")]
    pub(crate) all: bool,

    /// Apply the changes (without this flag, prints a dry-run summary).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
}

// ─── install-hook types ───────────────────────────────────────────────────────

#[derive(ValueEnum, Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum HookType {
    /// Run before each `git commit`.
    #[value(name = "pre-commit")]
    PreCommit,
    /// Run before each `git push`.
    #[value(name = "pre-push")]
    PrePush,
}

impl HookType {
    pub(crate) fn hook_name(&self) -> &'static str {
        match self {
            HookType::PreCommit => "pre-commit",
            HookType::PrePush => "pre-push",
        }
    }
}

#[derive(ValueEnum, Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum HookMode {
    /// Scan staged files and block the commit if secrets are detected.
    /// No files are modified.
    Scan,
    /// Sanitize staged files in place and re-stage them before committing.
    /// WARNING: the committed content will differ from what you typed.
    Sanitize,
}

#[derive(Parser, Debug)]
#[command(after_help = "\
NOTE\n  \
  The hook calls `scour-secrets` from PATH at commit time — the binary must be\n  \
  installed on every machine that will run the hook. If `scour-secrets` is not\n  \
  found the hook silently passes rather than blocking the commit.")]
pub(crate) struct InstallHookArgs {
    /// Git hook type to install.
    #[arg(long, value_enum, default_value = "pre-commit", value_name = "HOOK")]
    pub(crate) hook: HookType,

    /// Hook behaviour: scan blocks the commit; sanitize modifies staged files.
    #[arg(long, value_enum, default_value = "scan", value_name = "MODE")]
    pub(crate) mode: HookMode,

    /// Install the hook globally so it applies to every git repository on
    /// this machine. Writes to the directory returned by
    /// `git config --global core.hooksPath` (or ~/.config/git/hooks/ if
    /// not configured).
    #[arg(long)]
    pub(crate) global: bool,

    /// Overwrite an existing hook without prompting. By default the command
    /// refuses to overwrite a hook it did not install.
    #[arg(long, short = 'f')]
    pub(crate) force: bool,

    /// Remove the hook previously installed by `scour-secrets install-hook`.
    /// Has no effect on hooks not created by this command.
    #[arg(long)]
    pub(crate) remove: bool,

    /// App bundle(s) to load in the hook. Comma-separated. Repeatable.
    #[arg(long, value_name = "APPS", value_delimiter = ',')]
    pub(crate) app: Vec<String>,

    /// Path to a secrets file to bake into the hook invocation.
    #[arg(short = 's', long, value_name = "FILE")]
    pub(crate) secrets_file: Option<PathBuf>,

    /// Print the hook script that would be installed without writing any files.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Parser, Debug)]
pub(crate) struct InitArgs {
    /// Hook type to install.
    #[arg(long, value_enum, default_value = "pre-commit", value_name = "HOOK")]
    pub(crate) hook: HookType,

    /// Hook behaviour: scan blocks the commit without modifying files;
    /// sanitize rewrites staged files in place.
    #[arg(long, value_enum, default_value = "scan", value_name = "MODE")]
    pub(crate) mode: HookMode,

    /// Install the hook globally (all repositories on this machine).
    #[arg(long)]
    pub(crate) global: bool,

    /// Overwrite an existing settings file even if it already exists.
    #[arg(long, short = 'f')]
    pub(crate) force: bool,

    /// Print what would be created without writing any files.
    #[arg(long)]
    pub(crate) dry_run: bool,
}
