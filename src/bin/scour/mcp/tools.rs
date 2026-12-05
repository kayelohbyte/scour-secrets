//! Tool implementations. Each builds a CLI invocation, runs it through
//! [`run_cli`], and shapes the result.

use super::config::Config;
use super::guards::{
    check_content_size, no_flag, validate_app_name, validate_files_path, validate_path,
    BUILTIN_TEMPLATES,
};
use super::namespace::{self, Settings};
use super::params::{
    ArchiveFilterParam, BuildSecretsParams, FileResult, InitParams, InlineKind, InlinePattern,
    ProcessorInfo, ProcessorList, ReportFormat, SanitizeOutput, SanitizeParams, ScanParams,
    SecretsFileOutput, StripParams, TemplateInfo, TemplateList, TestAllowlistParams,
    TestPatternParams,
};
use super::runner::{encode_stdin_values, run_cli, Password};
use crate::input::{default_archive_output, default_plain_output, uniquify_output_path};
use scour_secrets::ArchiveFormat;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

type ToolResult<T> = Result<T, String>;

const NO_STRUCTURED_HANDOFF: &str = "--no-structured-handoff";

fn s(v: &str) -> String {
    v.to_string()
}

/// A private (0700) scratch directory, removed when dropped.
fn temp_dir() -> ToolResult<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix("scour-secrets-mcp-")
        .tempdir()
        .map_err(|e| format!("cannot create a temporary directory: {e}"))
}

/// Write `data` to a new owner-only (0600) file.
fn write_private(path: &Path, data: &[u8]) -> ToolResult<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    f.write_all(data)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Serialise inline patterns into a temporary JSON secrets file.
fn inline_secrets_json(patterns: &[InlinePattern]) -> ToolResult<Zeroizing<Vec<u8>>> {
    let entries = patterns
        .iter()
        .map(|p| {
            let kind = p.kind.unwrap_or(InlineKind::Literal);
            let kind_str = match kind {
                InlineKind::Regex => "regex",
                InlineKind::Literal => "literal",
                InlineKind::Allow => "allow",
            };
            if kind != InlineKind::Allow && p.category.is_none() {
                return Err(format!(
                    "pattern \"{}\" requires a category when kind is \"{kind_str}\"",
                    p.name
                ));
            }
            let mut e = serde_json::Map::new();
            e.insert("pattern".into(), Value::String(p.pattern.clone()));
            e.insert("kind".into(), Value::String(kind_str.into()));
            e.insert("label".into(), Value::String(p.name.clone()));
            if let Some(c) = &p.category {
                e.insert("category".into(), Value::String(c.clone()));
            }
            Ok(Value::Object(e))
        })
        .collect::<ToolResult<Vec<_>>>()?;
    serde_json::to_vec_pretty(&entries)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot encode inline patterns: {e}"))
}

/// Read a report written by `--report`: JSON/SARIF parsed, HTML as a string.
fn read_report(path: &Path, format: Option<ReportFormat>) -> ToolResult<Value> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read report: {e}"))?;
    if format == Some(ReportFormat::Html) {
        Ok(Value::String(text))
    } else {
        serde_json::from_str(&text).map_err(|e| format!("report is not valid JSON: {e}"))
    }
}

/// Output file name the CLI gives `input` (archives keep their compound
/// extension; plain files get `-sanitized` before the last one).
fn default_output_name(input: &str) -> String {
    let p = Path::new(input);
    let out = match ArchiveFormat::from_path(input) {
        Some(fmt) => default_archive_output(p, fmt),
        None => default_plain_output(p),
    };
    out.file_name()
        .map_or_else(|| "output".into(), |n| n.to_string_lossy().into_owned())
}

/// The output paths the CLI will choose for `files` written into `dir`,
/// computed with the CLI's own naming and collision rules. Must run before
/// the CLI does, since collision handling looks at what already exists.
fn plan_outputs(files: &[String], dir: &Path) -> Vec<PathBuf> {
    let mut used = HashSet::new();
    files
        .iter()
        .map(|f| uniquify_output_path(dir.join(default_output_name(f)), &mut used))
        .collect()
}

/// Inputs the CLI writes as archives (or skips as binary without
/// `include_binary`): the result is a path, never inline text.
fn is_archive_like(p: &str) -> bool {
    let lower = p.to_ascii_lowercase();
    ArchiveFormat::from_path(p).is_some()
        || [".bz2", ".xz", ".zst"].iter().any(|e| lower.ends_with(e))
}

fn file_name_of(p: &Path) -> String {
    p.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

fn validate_inputs(
    cfg: &Config,
    content: Option<&String>,
    files: Option<&Vec<String>>,
) -> ToolResult<()> {
    let has_files = files.is_some_and(|f| !f.is_empty());
    match (content, has_files) {
        (None, false) => Err("Either 'content' or 'files' must be provided".into()),
        (Some(_), true) => {
            Err("'content' and 'files' are mutually exclusive — provide one or the other".into())
        }
        (Some(c), false) => check_content_size(cfg, c),
        (None, true) => {
            for f in files.into_iter().flatten() {
                no_flag(f, "files entry")?;
                validate_path(f, "files", true)?;
                validate_files_path(cfg, f)?;
            }
            Ok(())
        }
    }
}

fn validate_archive_filters(filters: &[ArchiveFilterParam]) -> ToolResult<()> {
    for af in filters {
        for p in &af.only {
            no_flag(p, "archive_filters only pattern")?;
        }
        for p in &af.exclude {
            no_flag(p, "archive_filters exclude pattern")?;
        }
    }
    Ok(())
}

/// `files` interleaved with their `--only` / `--exclude` filters, the form
/// the CLI's pre-parser expects (`a.zip --only '*.log' --exclude '*.tmp'`).
fn input_args(files: &[String], filters: &[ArchiveFilterParam]) -> Vec<String> {
    let mut out = Vec::new();
    for f in files {
        out.push(f.clone());
        if let Some(filter) = filters.iter().rev().find(|af| &af.path == f) {
            if !filter.only.is_empty() {
                out.push(s("--only"));
                out.extend(filter.only.iter().cloned());
            }
            if !filter.exclude.is_empty() {
                out.push(s("--exclude"));
                out.extend(filter.exclude.iter().cloned());
            }
        }
    }
    out
}

fn push_list(args: &mut Vec<String>, flag: &str, values: &[String], what: &str) -> ToolResult<()> {
    for v in values {
        no_flag(v, what)?;
        args.extend([s(flag), v.clone()]);
    }
    Ok(())
}

fn push_apps(args: &mut Vec<String>, apps: &[String]) -> ToolResult<()> {
    if !apps.is_empty() {
        for a in apps {
            validate_app_name(a)?;
        }
        args.extend([s("--app"), apps.join(",")]);
    }
    Ok(())
}

fn check_range(name: &str, v: Option<f64>, min: f64, max: f64) -> ToolResult<()> {
    match v {
        Some(x) if !(min..=max).contains(&x) => {
            Err(format!("{name} must be between {min} and {max}"))
        }
        _ => Ok(()),
    }
}

/// Pattern source shared by sanitize and scan: namespace, or seed /
/// profile / secrets file / inline patterns.
struct PatternSource {
    password: Option<Password>,
    settings: Option<Settings>,
}

struct SourceArgs<'a> {
    namespace: Option<&'a str>,
    profile: Option<&'a str>,
    secrets_file: Option<&'a str>,
    patterns: &'a [InlinePattern],
    seed: Option<&'a str>,
}

fn push_pattern_source(
    cfg: &Config,
    args: &mut Vec<String>,
    tmp: &Path,
    src: &SourceArgs<'_>,
) -> ToolResult<PatternSource> {
    if let Some(ns_name) = src.namespace {
        let ns = namespace::resolve(cfg, ns_name)?;
        args.extend([s("-s"), ns.secrets_file.to_string_lossy().into_owned()]);
        if ns.password.is_some() {
            args.push(s("--encrypted-secrets"));
        }
        // An explicit profile overrides the namespace's.
        let profile = src
            .profile
            .map(String::from)
            .or_else(|| ns.profile_file.map(|p| p.to_string_lossy().into_owned()));
        if let Some(p) = profile {
            args.extend([s("--profile"), p]);
        }
        ns.settings.push_args(args);
        return Ok(PatternSource {
            password: ns.password,
            settings: Some(ns.settings),
        });
    }
    // Deterministic seeding applies outside namespace mode only.
    let password = src.seed.map(|seed| {
        args.push(s("--deterministic"));
        Zeroizing::new(seed.to_string())
    });
    if let Some(p) = src.profile {
        args.extend([s("--profile"), s(p)]);
    }
    if let Some(f) = src.secrets_file {
        args.extend([s("-s"), s(f)]);
    } else if !src.patterns.is_empty() {
        let path = tmp.join("secrets.json");
        write_private(&path, &inline_secrets_json(src.patterns)?)?;
        args.extend([s("-s"), path.to_string_lossy().into_owned()]);
    }
    Ok(PatternSource {
        password,
        settings: None,
    })
}

fn validate_ancillary(secrets_file: Option<&str>, profile: Option<&str>) -> ToolResult<()> {
    if let Some(f) = secrets_file {
        validate_path(f, "secrets_file", false)?;
        no_flag(f, "secrets_file")?;
    }
    if let Some(p) = profile {
        validate_path(p, "profile", false)?;
        no_flag(p, "profile")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// sanitize
// ---------------------------------------------------------------------------

/// The `sanitize` tool.
pub(crate) async fn sanitize(cfg: &Config, mut p: SanitizeParams) -> ToolResult<SanitizeOutput> {
    validate_inputs(cfg, p.content.as_ref(), p.files.as_ref())?;
    let files: Vec<String> = p.files.take().unwrap_or_default();
    let has_files = !files.is_empty();
    if p.output_file.is_some() && p.output_dir.is_some() {
        return Err(
            "'output_file' and 'output_dir' are mutually exclusive — provide one or the other"
                .into(),
        );
    }
    if let Some(of) = &p.output_file {
        no_flag(of, "output_file")?;
        validate_path(of, "output_file", true)?;
        validate_files_path(cfg, of)?;
        if files.len() > 1 {
            return Err("'output_file' can only be used with a single input; use 'output_dir' for multiple files".into());
        }
    }
    if let Some(od) = &p.output_dir {
        no_flag(od, "output_dir")?;
        validate_path(od, "output_dir", true)?;
        validate_files_path(cfg, od)?;
    }
    validate_archive_filters(&p.archive_filters)?;
    validate_ancillary(p.secrets_file.as_deref(), p.profile.as_deref())?;
    if let Some(t) = &p.llm_template {
        if !BUILTIN_TEMPLATES.contains(&t.as_str()) {
            validate_path(t, "llm_template", false)?;
            no_flag(t, "llm_template")?;
        }
    }
    check_range("entropy_threshold", p.entropy_threshold, 0.0, 8.0)?;
    check_range(
        "max_archive_depth",
        p.max_archive_depth.map(f64::from),
        1.0,
        10.0,
    )?;
    if p.max_context_matches == Some(0) {
        return Err("max_context_matches must be at least 1".into());
    }

    let tmp = temp_dir()?;
    let mut args: Vec<String> = Vec::new();

    // Structured handoff follows CLI defaults unless the caller opts out, or
    // a profile has nowhere to write back to (the CLI hard-errors on that
    // combination; a one-shot profile pass is the useful meaning here).
    let has_write_back_target = p.secrets_file.is_some()
        || p.namespace.is_some()
        || p.app.len() == 1
        || !p.patterns.is_empty();
    if p.no_structured_handoff || (p.profile.is_some() && !has_write_back_target) {
        args.push(s(NO_STRUCTURED_HANDOFF));
    }
    if let Some(f) = p.format {
        args.extend([s("--format"), s(f.flag_value())]);
    }
    let source = push_pattern_source(
        cfg,
        &mut args,
        tmp.path(),
        &SourceArgs {
            namespace: p.namespace.as_deref(),
            profile: p.profile.as_deref(),
            secrets_file: p.secrets_file.as_deref(),
            patterns: &p.patterns,
            seed: p.seed.as_deref(),
        },
    )?;
    push_apps(&mut args, &p.app)?;
    push_list(&mut args, "--allow", &p.allow, "allow pattern")?;
    if p.force_text {
        args.push(s("--force-text"));
    }
    if p.include_binary {
        args.push(s("--include-binary"));
    }
    if p.hidden {
        args.push(s("--hidden"));
    }
    push_list(&mut args, "--exclude-path", &p.exclude_path, "exclude_path")?;
    push_list(&mut args, "--include-path", &p.include_path, "include_path")?;
    if let Some(t) = p.entropy_threshold {
        args.extend([s("--entropy-threshold"), t.to_string()]);
    }
    if let Some(t) = &p.llm_template {
        args.extend([s("--llm"), t.clone()]);
    }
    if p.strict {
        args.push(s("--strict"));
    }
    let depth = effective_depth(cfg, p.max_archive_depth, source.settings.as_ref());
    args.extend([s("--max-archive-depth"), depth.to_string()]);
    if let Some(t) = cfg.threads {
        args.extend([s("--threads"), t.to_string()]);
    }

    // A report is produced for `report` and for `extract_context`.
    let report_path = (p.report || p.extract_context).then(|| {
        let ext = match p.report_format {
            Some(ReportFormat::Sarif) => "sarif",
            Some(ReportFormat::Html) => "html",
            _ => "json",
        };
        tmp.path().join(format!("report.{ext}"))
    });
    if let Some(rp) = &report_path {
        args.extend([s("--report"), rp.to_string_lossy().into_owned()]);
        if let Some(f) = p.report_format {
            args.extend([s("--report-format"), s(f.as_str())]);
        }
    }
    if p.extract_context {
        args.push(s("--extract-context"));
        if let Some(n) = p.context_lines {
            args.extend([s("--context-lines"), n.to_string()]);
        }
        if !p.context_keywords.is_empty() {
            let joined = p.context_keywords.join(",");
            no_flag(&joined, "context_keywords")?;
            args.extend([s("--context-keywords"), joined]);
            if p.context_keywords_replace {
                args.push(s("--context-keywords-replace"));
            }
        }
        if let Some(n) = p.max_context_matches {
            args.extend([s("--max-context-matches"), n.to_string()]);
        }
        if p.context_case_sensitive {
            args.push(s("--context-case-sensitive"));
        }
    }
    let report = |out: &mut SanitizeOutput| -> ToolResult<()> {
        if let Some(rp) = &report_path {
            out.report = Some(read_report(rp, p.report_format)?);
        }
        Ok(())
    };
    let pw = source.password.as_ref();

    // ── Inline content, piped through stdin ─────────────────────────────────
    if let Some(content) = &p.content {
        let stdin = Some(content.as_bytes());
        let mut out = SanitizeOutput::default();
        if p.llm_template.is_some() {
            // --llm prints the formatted prompt on stdout.
            let mut a = vec![s("-")];
            a.extend(args);
            let r = run_cli(cfg, &a, stdin, pw).await?.ok()?;
            out.content = Some(r.stdout);
        } else if let Some(of) = &p.output_file {
            let mut a = vec![s("-"), s("--output"), of.clone()];
            a.extend(args);
            run_cli(cfg, &a, stdin, pw).await?.ok()?;
            let size = std::fs::metadata(of).map_err(|e| format!("cannot stat {of}: {e}"))?;
            out.output = Some(of.clone());
            out.size = Some(size.len());
            out.written = Some(true);
        } else {
            let out_path = tmp.path().join("output.txt");
            let mut a = vec![
                s("-"),
                s("--output"),
                out_path.to_string_lossy().into_owned(),
            ];
            a.extend(args);
            run_cli(cfg, &a, stdin, pw).await?.ok()?;
            let bytes = std::fs::read(&out_path).map_err(|e| format!("cannot read output: {e}"))?;
            out.content = Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        report(&mut out)?;
        return Ok(out);
    }

    // ── Files ───────────────────────────────────────────────────────────────
    let inputs = input_args(&files, &p.archive_filters);

    // With files, --llm writes the sanitized files to disk and prints a
    // prompt that references them. Without a caller target those paths would
    // point into this call's temp dir, deleted on return, so default to the
    // first input's directory (where the CLI itself writes).
    if p.llm_template.is_some() && has_files && p.output_file.is_none() && p.output_dir.is_none() {
        let first = std::path::absolute(&files[0]).unwrap_or_else(|_| PathBuf::from(&files[0]));
        p.output_dir = Some(
            first
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_string_lossy()
                .into_owned(),
        );
    }

    if let Some(target) = p.output_file.clone().or_else(|| p.output_dir.clone()) {
        let planned = if let Some(dir) = &p.output_dir {
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {dir}: {e}"))?;
            plan_outputs(&files, Path::new(dir))
        } else {
            vec![PathBuf::from(&target)]
        };
        let mut a = inputs;
        a.extend([s("--output"), target]);
        a.extend(args);
        let r = run_cli(cfg, &a, None, pw).await?.ok()?;
        let mut out = SanitizeOutput::default();
        if p.llm_template.is_some() {
            out.content = Some(r.stdout);
        } else {
            out.results = Some(
                files
                    .iter()
                    .zip(&planned)
                    .map(|(input, path)| FileResult {
                        input: input.clone(),
                        file: file_name_of(path),
                        output: Some(path.to_string_lossy().into_owned()),
                        content: None,
                        binary: None,
                        size: std::fs::metadata(path).ok().map(|m| m.len()),
                        written: Some(true),
                    })
                    .collect(),
            );
        }
        report(&mut out)?;
        return Ok(out);
    }

    // Inline results: sanitize into the temp dir and read back.
    let out_dir = tmp.path().join("out");
    std::fs::create_dir(&out_dir).map_err(|e| format!("cannot create output dir: {e}"))?;
    let planned = plan_outputs(&files, &out_dir);
    let mut a = inputs;
    a.extend([s("--output"), out_dir.to_string_lossy().into_owned()]);
    a.extend(args);
    let r = run_cli(cfg, &a, None, pw).await?.ok()?;
    let mut out = SanitizeOutput::default();
    if p.llm_template.is_some() {
        out.content = Some(r.stdout);
        report(&mut out)?;
        return Ok(out);
    }
    let mut results = Vec::with_capacity(files.len());
    for (input, produced) in files.iter().zip(&planned) {
        let name = file_name_of(produced);
        if is_archive_like(input) {
            // An archive blob is useless inline and the temp dir is about to
            // go, so persist it next to its input (where the CLI writes by
            // default) and report the path.
            if !produced.exists() {
                let reason = r.stderr_excerpt();
                return Err(format!(
                    "no sanitized output was produced for '{input}' — the CLI skipped it: {}",
                    if reason.is_empty() {
                        "(no reason reported)".into()
                    } else {
                        reason
                    }
                ));
            }
            let abs = std::path::absolute(input).unwrap_or_else(|_| PathBuf::from(input));
            let final_path = abs.parent().unwrap_or_else(|| Path::new(".")).join(&name);
            move_file(produced, &final_path)?;
            let size = std::fs::metadata(&final_path).map(|m| m.len()).ok();
            results.push(FileResult {
                input: input.clone(),
                file: name,
                output: Some(final_path.to_string_lossy().into_owned()),
                content: None,
                binary: Some(true),
                size,
                written: Some(true),
            });
        } else {
            let bytes = std::fs::read(produced)
                .map_err(|e| format!("cannot read sanitized output for '{input}': {e}"))?;
            results.push(FileResult {
                input: input.clone(),
                file: name,
                output: None,
                content: Some(String::from_utf8_lossy(&bytes).into_owned()),
                binary: None,
                size: None,
                written: None,
            });
        }
    }
    out.results = Some(results);
    report(&mut out)?;
    Ok(out)
}

/// Move a file, copying when the rename crosses filesystems.
fn move_file(from: &Path, to: &Path) -> ToolResult<()> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to)
        .and_then(|_| std::fs::remove_file(from))
        .map_err(|e| format!("cannot move sanitized output to {}: {e}", to.display()))
}

/// Call value, else the namespace's setting, else the server default.
fn effective_depth(cfg: &Config, call: Option<u32>, settings: Option<&Settings>) -> u64 {
    call.map(u64::from)
        .or_else(|| settings.and_then(|s| s.max_archive_depth))
        .unwrap_or_else(|| u64::from(cfg.max_archive_depth))
}

/// Text form of a sanitize result: bare text for plain inline content,
/// pretty JSON otherwise.
pub(crate) fn sanitize_text(out: &SanitizeOutput) -> String {
    match out {
        SanitizeOutput {
            content: Some(c),
            results: None,
            report: None,
            written: None,
            ..
        } => c.clone(),
        _ => pretty(out),
    }
}

pub(crate) fn pretty<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into())
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

/// The `scan` tool: a dry run with a JSON report and no write-back.
pub(crate) async fn scan(cfg: &Config, p: ScanParams) -> ToolResult<Value> {
    validate_inputs(cfg, p.content.as_ref(), p.files.as_ref())?;
    validate_archive_filters(&p.archive_filters)?;
    validate_ancillary(p.secrets_file.as_deref(), p.profile.as_deref())?;
    check_range("entropy_threshold", p.entropy_threshold, 0.0, 8.0)?;
    check_range(
        "max_archive_depth",
        p.max_archive_depth.map(f64::from),
        1.0,
        10.0,
    )?;

    let tmp = temp_dir()?;
    let report_path = tmp.path().join("report.json");
    let mut args = vec![
        s("--dry-run"),
        s("--report"),
        report_path.to_string_lossy().into_owned(),
        s(NO_STRUCTURED_HANDOFF),
    ];
    if let Some(f) = p.format {
        args.extend([s("--format"), s(f.flag_value())]);
    }
    let source = push_pattern_source(
        cfg,
        &mut args,
        tmp.path(),
        &SourceArgs {
            namespace: p.namespace.as_deref(),
            profile: p.profile.as_deref(),
            secrets_file: p.secrets_file.as_deref(),
            patterns: &p.patterns,
            seed: None,
        },
    )?;
    push_apps(&mut args, &p.app)?;
    push_list(&mut args, "--allow", &p.allow, "allow pattern")?;
    for (on, flag) in [
        (p.fail_on_match, "--fail-on-match"),
        (p.force_text, "--force-text"),
        (p.include_binary, "--include-binary"),
        (p.hidden, "--hidden"),
    ] {
        if on {
            args.push(s(flag));
        }
    }
    push_list(&mut args, "--exclude-path", &p.exclude_path, "exclude_path")?;
    push_list(&mut args, "--include-path", &p.include_path, "include_path")?;
    if let Some(t) = p.entropy_threshold {
        args.extend([s("--entropy-threshold"), t.to_string()]);
    }
    if p.strict {
        args.push(s("--strict"));
    }
    let depth = effective_depth(cfg, p.max_archive_depth, source.settings.as_ref());
    args.extend([s("--max-archive-depth"), depth.to_string()]);
    if let Some(t) = cfg.threads {
        args.extend([s("--threads"), t.to_string()]);
    }

    let (mut all, stdin) = match (&p.content, &p.files) {
        (Some(c), _) => (vec![s("-")], Some(c.as_bytes())),
        (None, files) => (
            input_args(files.as_deref().unwrap_or_default(), &p.archive_filters),
            None,
        ),
    };
    all.extend(args);
    let r = run_cli(cfg, &all, stdin, source.password.as_ref()).await?;
    // Exit 2 with --fail-on-match means "matches found", not failure.
    let detected = r.code == 2 && p.fail_on_match;
    if !detected && r.code != 0 {
        return Err(r.failure());
    }
    let report = read_report(&report_path, None)?;
    Ok(if p.fail_on_match {
        serde_json::json!({ "secrets_detected": detected, "report": report })
    } else {
        report
    })
}

// ---------------------------------------------------------------------------
// strip_config_values
// ---------------------------------------------------------------------------

/// The `strip_config_values` tool. Returns bare text for inline content, or
/// one result per file.
pub(crate) async fn strip_config_values(
    cfg: &Config,
    p: StripParams,
) -> ToolResult<Result<String, Vec<FileResult>>> {
    validate_inputs(cfg, p.content.as_ref(), p.files.as_ref())?;
    let delim = p.delimiter.unwrap_or_else(|| s("="));
    let comment = p.comment_prefix.unwrap_or_else(|| s("#"));
    if delim.chars().count() > 10 {
        return Err("delimiter must be at most 10 characters".into());
    }
    if comment.chars().count() > 20 {
        return Err("comment_prefix must be at most 20 characters".into());
    }
    no_flag(&delim, "delimiter")?;
    no_flag(&comment, "comment_prefix")?;
    let strip_args = [
        s("--strip-values"),
        s("--strip-delimiter"),
        delim,
        s("--strip-comment-prefix"),
        comment,
    ];
    let tmp = temp_dir()?;

    if let Some(content) = &p.content {
        let out_path = tmp.path().join("output.txt");
        let mut a = vec![
            s("-"),
            s("--output"),
            out_path.to_string_lossy().into_owned(),
        ];
        a.extend(strip_args);
        run_cli(cfg, &a, Some(content.as_bytes()), None)
            .await?
            .ok()?;
        let bytes = std::fs::read(&out_path).map_err(|e| format!("cannot read output: {e}"))?;
        return Ok(Ok(String::from_utf8_lossy(&bytes).into_owned()));
    }

    let files = p.files.unwrap_or_default();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir(&out_dir).map_err(|e| format!("cannot create output dir: {e}"))?;
    let planned = plan_outputs(&files, &out_dir);
    let mut a = files.clone();
    a.extend([s("--output"), out_dir.to_string_lossy().into_owned()]);
    a.extend(strip_args);
    run_cli(cfg, &a, None, None).await?.ok()?;
    files
        .iter()
        .zip(&planned)
        .map(|(input, produced)| {
            let bytes = std::fs::read(produced)
                .map_err(|e| format!("cannot read stripped output for '{input}': {e}"))?;
            Ok(FileResult {
                input: input.clone(),
                file: file_name_of(produced),
                output: None,
                content: Some(String::from_utf8_lossy(&bytes).into_owned()),
                binary: None,
                size: None,
                written: None,
            })
        })
        .collect::<ToolResult<Vec<_>>>()
        .map(Err)
}

// ---------------------------------------------------------------------------
// test_allowlist / test_pattern / list_apps
// ---------------------------------------------------------------------------

/// The `test_allowlist` tool.
pub(crate) async fn test_allowlist(cfg: &Config, p: TestAllowlistParams) -> ToolResult<Value> {
    if p.patterns.is_empty() {
        return Err("at least one pattern is required".into());
    }
    if p.values.is_empty() {
        return Err("at least one value is required".into());
    }
    let mut args = vec![s("allow-test"), s("--json")];
    push_list(&mut args, "--allow", &p.patterns, "allow pattern")?;
    // Values go through stdin, never argv: they may be real secrets.
    let stdin = encode_stdin_values(&p.values)?;
    let r = run_cli(cfg, &args, Some(&stdin), None).await?.ok()?;
    serde_json::from_str(&r.stdout).map_err(|e| format!("unexpected allow-test output: {e}"))
}

/// The `test_pattern` tool.
pub(crate) async fn test_pattern(cfg: &Config, p: TestPatternParams) -> ToolResult<Value> {
    if p.values.is_empty() {
        return Err("at least one value is required".into());
    }
    validate_ancillary(p.secrets_file.as_deref(), None)?;
    if p.namespace.is_some() && (p.secrets_file.is_some() || !p.patterns.is_empty()) {
        return Err("namespace cannot be combined with secrets_file or patterns".into());
    }
    let tmp = temp_dir()?;
    let mut args = vec![s("test-pattern"), s("--json")];
    let mut password = None;
    if let Some(ns_name) = &p.namespace {
        let ns = namespace::resolve(cfg, ns_name)?;
        args.extend([s("-s"), ns.secrets_file.to_string_lossy().into_owned()]);
        if ns.password.is_some() {
            args.push(s("--encrypted-secrets"));
        }
        password = ns.password;
    } else if let Some(f) = &p.secrets_file {
        args.extend([s("-s"), f.clone()]);
    } else if !p.patterns.is_empty() {
        let path = tmp.path().join("secrets.json");
        write_private(&path, &inline_secrets_json(&p.patterns)?)?;
        args.extend([s("-s"), path.to_string_lossy().into_owned()]);
    }
    push_apps(&mut args, &p.app)?;
    let stdin = encode_stdin_values(&p.values)?;
    let r = run_cli(cfg, &args, Some(&stdin), password.as_ref()).await?;
    // Exit 1 means some values matched nothing; the JSON is still valid.
    if r.code == 0 || r.code == 1 {
        if let Ok(v) = serde_json::from_str(&r.stdout) {
            return Ok(v);
        }
    }
    Err(r.failure())
}

/// The `list_apps` tool.
pub(crate) async fn list_apps(cfg: &Config) -> ToolResult<String> {
    Ok(run_cli(cfg, &[s("apps")], None, None).await?.ok()?.stdout)
}

// ---------------------------------------------------------------------------
// init / build_secrets
// ---------------------------------------------------------------------------

fn validate_output_path(cfg: &Config, p: &str) -> ToolResult<()> {
    validate_path(p, "output_path", false)?;
    no_flag(p, "output_path")?;
    validate_files_path(cfg, p)
}

/// The `init` tool.
pub(crate) async fn init(cfg: &Config, p: InitParams) -> ToolResult<(String, SecretsFileOutput)> {
    validate_output_path(cfg, &p.output_path)?;
    let mut args = vec![s("template"), s("--output"), p.output_path.clone()];
    if let Some(preset) = p.preset {
        args.push(s(preset.as_str()));
    }
    if p.overwrite {
        args.push(s("--overwrite"));
    }
    run_cli(cfg, &args, None, None).await?.ok()?;
    // The CLI's default preset.
    let preset = p.preset.map_or("balanced", |x| x.as_str());
    let content = std::fs::read_to_string(&p.output_path).unwrap_or_default();
    let preview = if content.is_empty() {
        String::new()
    } else {
        format!("\n\n--- {} ---\n{content}", p.output_path)
    };
    let path = &p.output_path;
    let text = format!(
        "Created secrets file: {path}\nPreset: {preset}\n\nNext steps:\n  \
         1. Edit the file to add patterns specific to your environment\n  \
         2. Run: scour-secrets <files> -s {path}\n  \
         3. Or encrypt it: scour-secrets encrypt {path} {path}.enc --password{preview}"
    );
    Ok((
        text,
        SecretsFileOutput {
            path: path.clone(),
            preset: Some(preset),
            custom_entries: 0,
            content,
        },
    ))
}

/// Quote a YAML double-quoted scalar.
fn yaml_quote(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `build_secrets` tool.
pub(crate) async fn build_secrets(
    cfg: &Config,
    p: BuildSecretsParams,
) -> ToolResult<(String, SecretsFileOutput)> {
    validate_output_path(cfg, &p.output_path)?;
    if !p.overwrite && Path::new(&p.output_path).exists() {
        return Err(format!(
            "File already exists: {}. Pass overwrite: true to replace it.",
            p.output_path
        ));
    }
    let mut content = if let Some(preset) = p.preset {
        let mut args = vec![
            s("template"),
            s(preset.as_str()),
            s("--output"),
            p.output_path.clone(),
        ];
        if p.overwrite {
            args.push(s("--overwrite"));
        }
        let r = run_cli(cfg, &args, None, None).await?;
        if r.code != 0 {
            return Err(format!(
                "scour-secrets template failed: {}",
                r.stderr_excerpt()
            ));
        }
        std::fs::read_to_string(&p.output_path)
            .map_err(|e| format!("cannot read {}: {e}", p.output_path))?
    } else {
        format!(
            "# scour secrets file\n# Generated by build_secrets. Edit patterns as needed.\n\
             # Run: scour-secrets <input> -s {} -o <output>\n",
            p.output_path
        )
    };
    if !p.entries.is_empty() {
        content.push_str("\n# Custom entries\n");
        for e in &p.entries {
            let kind = e.kind.map_or("literal", |k| k.as_str());
            content.push_str(&format!("- label: {}\n", yaml_quote(&e.label)));
            content.push_str(&format!("  kind: {kind}\n"));
            // Single quotes keep regex backslashes readable; a pattern with
            // control characters needs the escaping double-quoted form.
            let pattern = if e.pattern.chars().any(char::is_control) {
                yaml_quote(&e.pattern)
            } else {
                format!("'{}'", e.pattern.replace('\'', "''"))
            };
            content.push_str(&format!("  pattern: {pattern}\n"));
            if let Some(c) = &e.category {
                content.push_str(&format!("  category: {}\n", yaml_quote(c)));
            }
            content.push('\n');
        }
    }
    std::fs::write(&p.output_path, &content)
        .map_err(|e| format!("cannot write {}: {e}", p.output_path))?;
    let preset = p.preset.map(|x| x.as_str());
    let mut text = format!("Created secrets file: {}", p.output_path);
    if let Some(pr) = preset {
        text.push_str(&format!("\nPreset: {pr}"));
    }
    if !p.entries.is_empty() {
        text.push_str(&format!("\nCustom entries added: {}", p.entries.len()));
    }
    text.push_str(&format!("\n\n--- {} ---\n{content}", p.output_path));
    Ok((
        text,
        SecretsFileOutput {
            path: p.output_path,
            preset,
            custom_entries: p.entries.len(),
            content,
        },
    ))
}

// ---------------------------------------------------------------------------
// Static catalogues
// ---------------------------------------------------------------------------

/// The `list_processors` result.
pub(crate) fn processors() -> ProcessorList {
    let p = |name, format_flag, description| ProcessorInfo {
        name,
        format_flag,
        description,
    };
    ProcessorList {
        processors: vec![
            p("json", "json", "JSON objects and arrays"),
            p("yaml", "yaml", "YAML documents"),
            p("toml", "toml", "TOML configuration files"),
            p("xml", "xml", "XML documents"),
            p("csv", "csv", "Comma-separated values"),
            p("jsonl", "jsonl", "Newline-delimited JSON (one object per line)"),
            p("key_value", "key-value", "Key=value pairs (e.g. .env files)"),
            p("env", "env", "Shell environment files (KEY=VALUE)"),
            p("ini", "ini", "INI configuration files with [sections]"),
            p("log", "log", "Unstructured log files (scanner only)"),
            p("text", "text", "Plain text (scanner only; default for unknown extensions)"),
        ],
        note: "Pass the format_flag value as the `format` parameter to sanitize or scan when auto-detection is insufficient.",
    }
}

/// Built-in LLM templates: name, tool-list description, prompt description.
pub(crate) const TEMPLATES: [(&str, &str); 3] = [
    (
        "troubleshoot",
        "Incident triage: asks the LLM to identify root cause, event sequence, and remediation steps from sanitized logs.",
    ),
    (
        "review-config",
        "Configuration audit: asks the LLM to flag misconfigurations, security concerns, and best-practice violations.",
    ),
    (
        "review-security",
        "Security posture review: asks the LLM to assess authentication, network exposure, TLS settings, hardcoded secrets, and known CVEs.",
    ),
];

/// The `list_templates` result.
pub(crate) fn templates() -> TemplateList {
    TemplateList {
        templates: TEMPLATES
            .iter()
            .map(|(name, description)| TemplateInfo { name, description })
            .collect(),
        note: "Pass the template name as llm_template to the sanitize tool, e.g. { llm_template: 'troubleshoot' }. The same templates are available as MCP prompts.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_names_follow_the_cli() {
        assert_eq!(
            default_output_name("archive.tar.gz"),
            "archive.sanitized.tar.gz"
        );
        assert_eq!(
            default_output_name("archive.TGZ"),
            "archive.sanitized.tar.gz"
        );
        assert_eq!(default_output_name("archive.tar"), "archive.sanitized.tar");
        assert_eq!(default_output_name("archive.zip"), "archive.sanitized.zip");
        assert_eq!(
            default_output_name("config.json.gz"),
            "config.json.sanitized.gz"
        );
        assert_eq!(default_output_name("/var/log/app.log"), "app-sanitized.log");
        assert_eq!(default_output_name("Makefile"), "Makefile-sanitized");
    }

    #[test]
    fn colliding_names_get_the_cli_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let planned = plan_outputs(&["a/x.log".into(), "b/x.log".into()], dir.path());
        assert_eq!(file_name_of(&planned[0]), "x-sanitized.log");
        assert_eq!(file_name_of(&planned[1]), "x-sanitized-1.log");
        // Existing files in the target are skipped too, as the CLI does.
        std::fs::write(dir.path().join("y-sanitized.log"), "").unwrap();
        let planned = plan_outputs(&["y.log".into()], dir.path());
        assert_eq!(file_name_of(&planned[0]), "y-sanitized-1.log");
    }

    #[test]
    fn inline_patterns_need_a_category_unless_allow() {
        let p = |kind, category: Option<&str>| InlinePattern {
            name: "n".into(),
            pattern: "x".into(),
            category: category.map(String::from),
            kind,
        };
        assert!(inline_secrets_json(&[p(None, None)]).is_err());
        assert!(inline_secrets_json(&[p(Some(InlineKind::Allow), None)]).is_ok());
        let json = inline_secrets_json(&[p(Some(InlineKind::Regex), Some("email"))]).unwrap();
        let v: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v[0]["kind"], "regex");
        assert_eq!(v[0]["label"], "n");
    }

    #[test]
    fn archive_filters_follow_their_archive() {
        let filters = vec![ArchiveFilterParam {
            path: "a.zip".into(),
            only: vec!["*.log".into()],
            exclude: vec!["*.tmp".into()],
        }];
        assert_eq!(
            input_args(&["a.zip".into(), "b.txt".into()], &filters),
            ["a.zip", "--only", "*.log", "--exclude", "*.tmp", "b.txt"]
        );
    }

    #[test]
    fn yaml_quote_escapes() {
        assert_eq!(yaml_quote("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn sanitize_text_is_bare_for_plain_content() {
        let plain = SanitizeOutput {
            content: Some("x".into()),
            ..SanitizeOutput::default()
        };
        assert_eq!(sanitize_text(&plain), "x");
        let with_report = SanitizeOutput {
            content: Some("x".into()),
            report: Some(Value::Null),
            ..SanitizeOutput::default()
        };
        assert!(sanitize_text(&with_report).starts_with('{'));
    }
}
