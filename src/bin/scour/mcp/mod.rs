//! `scour-secrets mcp`: the Model Context Protocol server.
//!
//! Built on rmcp, the official Rust SDK, and speaks protocol 2026-07-28 as
//! well as the earlier revisions clients still send. Tools wrap the CLI (see
//! [`runner`] for why each call runs in a child process), the built-in LLM
//! templates are exposed as prompts, and the reported server version is this
//! crate's own.
//!
//! - **stdio** (default): how MCP clients launch local servers.
//! - **`--http [PORT]`**: Streamable HTTP on `127.0.0.1` behind a bearer
//!   token (`SCOUR_SECRETS_MCP_HTTP_TOKEN`). 2026-07-28 clients are served
//!   statelessly; older clients get a session each, so one client
//!   disconnecting no longer takes the daemon down.

mod config;
mod guards;
mod namespace;
mod params;
mod runner;
mod tools;

use crate::cli_args::McpArgs;
use config::Config;
use params::{
    BuildSecretsParams, InitParams, ProcessorList, SanitizeOutput, SanitizeParams, ScanParams,
    SecretsFileOutput, StripParams, TemplateList, TestAllowlistParams, TestPatternParams,
};
use rmcp::handler::server::tool::{schema_for_input, schema_for_output};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, GetPromptRequestParams,
    GetPromptResponse, GetPromptResult, Implementation, JsonObject, ListPromptsResult,
    ListToolsResult, PaginatedRequestParams, Prompt, PromptArgument, PromptMessage, Role,
    ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler, ServiceExt};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Name reported in `serverInfo`.
const SERVER_NAME: &str = "scour-secrets-engine";
/// Calls allowed to run at once; more are refused rather than queued.
const MAX_CONCURRENT: usize = 4;

/// The MCP server.
#[derive(Clone)]
struct ScourServer {
    cfg: Arc<Config>,
    slots: Arc<Semaphore>,
}

/// Tool names.
mod name {
    pub(super) const SANITIZE: &str = "sanitize";
    pub(super) const SCAN: &str = "scan";
    pub(super) const STRIP: &str = "strip_config_values";
    pub(super) const TEST_ALLOWLIST: &str = "test_allowlist";
    pub(super) const LIST_APPS: &str = "list_apps";
    pub(super) const INIT: &str = "init";
    pub(super) const TEST_PATTERN: &str = "test_pattern";
    pub(super) const BUILD_SECRETS: &str = "build_secrets";
    pub(super) const LIST_PROCESSORS: &str = "list_processors";
    pub(super) const LIST_TEMPLATES: &str = "list_templates";
}

/// An open object schema, for results whose shape the CLI owns.
fn object_schema(description: &str) -> Arc<JsonObject> {
    let Value::Object(map) = serde_json::json!({
        "type": "object",
        "description": description,
        "additionalProperties": true,
    }) else {
        unreachable!("literal is an object")
    };
    Arc::new(map)
}

fn input<T: schemars::JsonSchema + 'static>() -> Arc<JsonObject> {
    schema_for_input::<T>().unwrap_or_else(|e| panic!("invalid input schema: {e}"))
}

fn empty_input() -> Arc<JsonObject> {
    let Value::Object(map) = serde_json::json!({ "type": "object", "properties": {} }) else {
        unreachable!("literal is an object")
    };
    Arc::new(map)
}

/// Annotations: `read_only`, `destructive`, `idempotent`. No tool reaches
/// beyond the local machine, so `openWorldHint` is always false.
fn hints(title: &str, read_only: bool, destructive: bool, idempotent: bool) -> ToolAnnotations {
    ToolAnnotations::with_title(title)
        .read_only(read_only)
        .destructive(destructive)
        .idempotent(idempotent)
        .open_world(false)
}

/// The tool catalogue.
#[allow(clippy::too_many_lines)] // one entry per tool; splitting obscures the list
fn tool_list() -> Vec<Tool> {
    vec![
        Tool::new(
            name::SANITIZE,
            "Replace sensitive values in text content or files with safe placeholders before the LLM reads them. This tool MODIFIES content — run scan first if you want to preview what will be replaced without committing. Prefer `files` (file paths) over `content` (inline text) whenever you have a path — the engine processes files directly so raw bytes never enter the LLM context, and binary/archive inputs are handled correctly. Zero-config start: omit secrets_file, namespace, and patterns and the engine automatically applies built-in patterns covering API keys (AWS, GCP, GitHub, Stripe, Slack, OpenAI, Anthropic, and the gitleaks ruleset), private keys, JWTs, emails, IPs, and more. The primary MCP use case: pipe logs or configs through this tool, then reason over the safe output. Set `llm_template: 'troubleshoot'` to get a fully-formatted incident-triage prompt ready to paste; set `llm_template: 'review-config'` for a configuration-audit prompt. Structured fields (passwords, tokens, API keys) are replaced with __SANITIZED-<hash>__ markers; typed values (emails, IPs) get realistic-looking substitutes of the same format. Archives are extracted and sanitized recursively. Supply a `seed` for consistent replacements across multiple calls in a session.",
            input::<SanitizeParams>(),
        )
        .with_raw_output_schema(schema_for_output::<SanitizeOutput>())
        // Writes output files (output_file may replace one) and, through
        // structured handoff, can add literals to a secrets file.
        .annotate(hints("Sanitize content or files", false, true, false)),
        Tool::new(
            name::SCAN,
            "Read-only audit — detects sensitive values and returns a structured JSON report without modifying any files. Run this before sanitize to preview what will be replaced, or as a security gate in CI pipelines. Prefer `files` (file paths) over `content` (inline text) whenever a path is available. Zero-config start: omit secrets_file, namespace, and patterns and the engine automatically applies built-in detection patterns. Use `fail_on_match` for yes/no security-gate workflows: the response becomes { secrets_detected, report }. Typical workflow: scan with no pattern source → observe gaps → build_secrets to add missing patterns → sanitize with the new file.",
            input::<ScanParams>(),
        )
        .with_raw_output_schema(object_schema(
            "The scan report ({ files: [...], ... }), or { secrets_detected, report } when fail_on_match is set.",
        ))
        .annotate(hints("Scan for secrets (read-only)", true, false, true)),
        Tool::new(
            name::STRIP,
            "Strip ALL values from key=value configuration files, preserving only keys, comments, section headers, and delimiters. Use this when you want to share configuration structure without any values — the result is not suitable for LLM reasoning (values are gone, not replaced). Use sanitize instead when you need values replaced with realistic-looking substitutes. Accepts inline `content` or one or more file paths via `files`; input files are never modified.",
            input::<StripParams>(),
        )
        .annotate(hints("Strip config values", true, false, true)),
        Tool::new(
            name::TEST_ALLOWLIST,
            "Verify that allowlist patterns cover the expected values before passing them to sanitize or scan via the `allow` parameter. Returns a per-value match result showing which pattern matched (or that no pattern matched), plus a summary count.",
            input::<TestAllowlistParams>(),
        )
        .with_raw_output_schema(object_schema("Per-value results and a summary."))
        .annotate(hints("Test allowlist patterns", true, false, true)),
        Tool::new(
            name::LIST_APPS,
            "List all available app bundles (built-in and user-defined) that can be passed to the `app` parameter of sanitize or scan. Call this before using `app` to confirm the bundle name — passing an unknown name to sanitize/scan will error.",
            empty_input(),
        )
        .annotate(hints("List app bundles", true, false, true)),
        Tool::new(
            name::INIT,
            "One-step project setup: create a starter secrets file on disk from a built-in preset. Use this when a user wants to start using scour-secrets — it generates a ready-to-use YAML secrets file. For more control (adding patterns discovered by scan), use build_secrets instead.",
            input::<InitParams>(),
        )
        .with_raw_output_schema(schema_for_output::<SecretsFileOutput>())
        .annotate(hints("Create a starter secrets file", false, true, true)),
        Tool::new(
            name::TEST_PATTERN,
            "WARNING: test values are echoed back verbatim in the response — never pass real secrets. Use synthetic or anonymised examples only. — Test which values are matched and replaced by a given secrets file, app bundle, or inline pattern set, without modifying any files. Returns a per-value result showing which pattern matched and what replacement category was applied. Typical workflow: build_secrets → test_pattern with synthetic examples → sanitize with confidence.",
            input::<TestPatternParams>(),
        )
        .with_raw_output_schema(object_schema("Per-value match results."))
        .annotate(hints("Test secrets patterns", true, false, true)),
        Tool::new(
            name::BUILD_SECRETS,
            "Build a tailored secrets file from specific patterns and write it to disk. Use this after scanning content and identifying what the default patterns missed — supply the exact literals or regexes you need and optionally start from a preset template. Returns the written file content. For a quick no-customisation start, use init instead.",
            input::<BuildSecretsParams>(),
        )
        .with_raw_output_schema(schema_for_output::<SecretsFileOutput>())
        .annotate(hints("Build a secrets file", false, true, true)),
        Tool::new(
            name::LIST_PROCESSORS,
            "List all supported input format processors (json, yaml, toml, csv, jsonl, etc.) and the format_flag value to pass as the `format` parameter to sanitize or scan. Most file types are auto-detected by extension — only call this when format detection fails.",
            empty_input(),
        )
        .with_raw_output_schema(schema_for_output::<ProcessorList>())
        .annotate(hints("List input formats", true, false, true)),
        Tool::new(
            name::LIST_TEMPLATES,
            "List the built-in LLM prompt templates available via the `llm_template` parameter of the sanitize tool (and as MCP prompts). Each template wraps the sanitized output in a ready-to-use prompt for a specific analysis task.",
            empty_input(),
        )
        .with_raw_output_schema(schema_for_output::<TemplateList>())
        .annotate(hints("List LLM templates", true, false, true)),
    ]
}

/// The built-in LLM templates as prompts.
fn prompt_list() -> Vec<Prompt> {
    tools::TEMPLATES
        .iter()
        .map(|(name, description)| {
            Prompt::new(
                *name,
                Some(format!(
                    "{description} Sanitizes the given file or text first; only the sanitized form reaches the prompt."
                )),
                Some(vec![
                    PromptArgument::new("path").with_description(
                        "File or archive to sanitize. The sanitized copy is written next to it and the prompt references it. Give this or `content`.",
                    ),
                    PromptArgument::new("content")
                        .with_description("Inline text to sanitize instead of a file."),
                    PromptArgument::new("app").with_description(
                        "Comma-separated app bundle names to load (e.g. gitlab,nginx).",
                    ),
                    PromptArgument::new("namespace")
                        .with_description("Customer namespace under SCOUR_SECRETS_SECRETS_DIR."),
                ]),
            )
        })
        .collect()
}

/// Deserialise tool arguments. Serde's messages can quote the offending
/// value, so only field-level problems are reported verbatim.
fn parse_args<T: DeserializeOwned>(args: Option<JsonObject>) -> Result<T, String> {
    serde_json::from_value(Value::Object(args.unwrap_or_default())).map_err(|e| {
        let msg = e.to_string();
        if msg.starts_with("missing field") {
            format!("invalid arguments: {msg}")
        } else {
            "invalid arguments: a value has the wrong type or is not one of the allowed values"
                .into()
        }
    })
}

fn error_result(msg: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(format!("Error: {msg}"))])
}

fn text_result(text: String, structured: Option<Value>) -> CallToolResult {
    let mut r = CallToolResult::success(vec![ContentBlock::text(text)]);
    r.structured_content = structured;
    r
}

/// Pretty JSON text plus the same value as structured content.
fn json_result<T: serde::Serialize>(v: &T) -> CallToolResult {
    text_result(tools::pretty(v), serde_json::to_value(v).ok())
}

impl ScourServer {
    async fn dispatch(
        &self,
        name: &str,
        args: Option<JsonObject>,
    ) -> Result<CallToolResult, String> {
        let cfg = self.cfg.as_ref();
        // Static catalogues need no subprocess and no slot.
        match name {
            name::LIST_PROCESSORS => return Ok(json_result(&tools::processors())),
            name::LIST_TEMPLATES => return Ok(json_result(&tools::templates())),
            _ => {}
        }
        let _slot = self.slots.clone().try_acquire_owned().map_err(|_| {
            format!(
                "Too many concurrent requests (max {MAX_CONCURRENT}). Retry after current calls complete."
            )
        })?;
        Ok(match name {
            name::SANITIZE => {
                let out = tools::sanitize(cfg, parse_args(args)?).await?;
                text_result(tools::sanitize_text(&out), serde_json::to_value(&out).ok())
            }
            name::SCAN => {
                let report = tools::scan(cfg, parse_args(args)?).await?;
                let structured = report.is_object().then(|| report.clone());
                text_result(tools::pretty(&report), structured)
            }
            name::STRIP => match tools::strip_config_values(cfg, parse_args(args)?).await? {
                Ok(text) => text_result(text, None),
                Err(results) => text_result(tools::pretty(&results), None),
            },
            name::TEST_ALLOWLIST => {
                let v = tools::test_allowlist(cfg, parse_args(args)?).await?;
                let structured = v.is_object().then(|| v.clone());
                text_result(tools::pretty(&v), structured)
            }
            name::TEST_PATTERN => {
                let v = tools::test_pattern(cfg, parse_args(args)?).await?;
                let structured = v.is_object().then(|| v.clone());
                text_result(tools::pretty(&v), structured)
            }
            name::LIST_APPS => text_result(tools::list_apps(cfg).await?, None),
            name::INIT => {
                let (text, out) = tools::init(cfg, parse_args::<InitParams>(args)?).await?;
                text_result(text, serde_json::to_value(&out).ok())
            }
            name::BUILD_SECRETS => {
                let (text, out) = tools::build_secrets(cfg, parse_args(args)?).await?;
                text_result(text, serde_json::to_value(&out).ok())
            }
            other => return Err(format!("unknown tool '{other}'")),
        })
    }

    async fn render_prompt(&self, req: &GetPromptRequestParams) -> Result<String, String> {
        if !tools::TEMPLATES.iter().any(|(n, _)| *n == req.name) {
            return Err(format!("unknown prompt '{}'", req.name));
        }
        let args = req.arguments.clone().unwrap_or_default();
        let arg = |k: &str| {
            args.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let params = SanitizeParams {
            content: arg("content"),
            files: arg("path").map(|p| vec![p]),
            app: arg("app")
                .map(|a| a.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default(),
            namespace: arg("namespace"),
            llm_template: Some(req.name.clone()),
            ..SanitizeParams::default()
        };
        let _slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| format!("Too many concurrent requests (max {MAX_CONCURRENT})."))?;
        let out = tools::sanitize(self.cfg.as_ref(), params).await?;
        Ok(out.content.unwrap_or_default())
    }
}

impl ServerHandler for ScourServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        )
        .with_server_info(
            Implementation::new(SERVER_NAME, env!("CARGO_PKG_VERSION"))
                .with_title("scour-secrets"),
        )
        .with_instructions(
            "Sanitize logs, configs and archives before reading them: call `sanitize` (or `scan` to preview) with file paths so raw secrets never enter the context.",
        )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tool_list()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tool_list().into_iter().find(|t| t.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let result = match self.dispatch(&request.name, request.arguments).await {
            Ok(r) => r,
            Err(msg) => error_result(&msg),
        };
        Ok(result.into())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        Ok(ListPromptsResult::with_all_items(prompt_list()))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        match self.render_prompt(&request).await {
            Ok(text) => Ok(
                GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                    .with_description(format!("{} (sanitized)", request.name))
                    .into(),
            ),
            Err(msg) => Err(ErrorData::invalid_params(msg, None)),
        }
    }
}

// ---------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------

/// Entry point for `scour-secrets mcp`.
pub(crate) fn run_mcp(args: &McpArgs) -> Result<(), (String, i32)> {
    let http = match args.http {
        Some(0) => return Err(("--http port must be between 1 and 65535, got 0".into(), 1)),
        Some(port) => {
            let token = std::env::var("SCOUR_SECRETS_MCP_HTTP_TOKEN")
                .ok()
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    (
                        "SCOUR_SECRETS_MCP_HTTP_TOKEN must be set when using --http".to_string(),
                        1,
                    )
                })?;
            Some((port, zeroize::Zeroizing::new(token)))
        }
        None => None,
    };
    let cfg = Config::from_env().map_err(|e| (e, 1))?;
    let server = ScourServer {
        cfg: Arc::new(cfg),
        slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| (format!("cannot start the async runtime: {e}"), 1))?;
    runtime.block_on(async move {
        match http {
            Some((port, token)) => serve_http(server, port, &token).await,
            None => serve_stdio(server).await,
        }
    })
}

async fn serve_stdio(server: ScourServer) -> Result<(), (String, i32)> {
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| (format!("MCP handshake failed: {e}"), 1))?;
    tokio::select! {
        r = running.waiting() => {
            r.map_err(|e| (format!("MCP server stopped: {e}"), 1))?;
        }
        () = shutdown_signal() => {}
    }
    Ok(())
}

/// Resolves on Ctrl-C or SIGTERM.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// SHA-256 of `v`, so the token comparison below runs over fixed-length
/// digests: no early exit on the first differing byte, and no length leak.
fn digest(v: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(v).into()
}

fn token_matches(provided: Option<&[u8]>, expected: &[u8; 32]) -> bool {
    let Some(p) = provided else { return false };
    let got = digest(p);
    got.iter()
        .zip(expected)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

async fn serve_http(server: ScourServer, port: u16, token: &str) -> Result<(), (String, i32)> {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    use rmcp::transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    };

    let expected = Arc::new(digest(format!("Bearer {token}").as_bytes()));
    // Room for the largest inline content an operator allows, JSON-escaped.
    let body_limit = (server.cfg.max_content_bytes * 2 + 64 * 1024).max(4 * 1024 * 1024);
    let factory = server.clone();
    let service = StreamableHttpService::new(
        move || Ok(factory.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            // A loopback daemon has no browser callers: refuse any request
            // that carries an Origin (DNS-rebinding and drive-by defence on
            // top of the Host check and the token).
            .enforce_origin_validation()
            .with_max_request_body_bytes(body_limit),
    );
    let auth = axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let expected = expected.clone();
            async move {
                let provided = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .map(axum::http::HeaderValue::as_bytes);
                if token_matches(provided, &expected) {
                    next.run(req).await
                } else {
                    (StatusCode::UNAUTHORIZED, "Unauthorized").into_response()
                }
            }
        },
    );
    let app = axum::Router::new()
        .route_service("/mcp", service)
        .route_layer(auth)
        .fallback(|| async { (StatusCode::NOT_FOUND, "Not Found") });

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| (format!("cannot listen on 127.0.0.1:{port}: {e}"), 1))?;
    let bound = listener.local_addr().map_or(port, |a| a.port());
    eprintln!("scour-secrets mcp daemon ready on 127.0.0.1:{bound}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| {
            (
                format!("HTTP server failed: {}", std::any::type_name_of_val(&e)),
                1,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_annotations_and_a_valid_schema() {
        let tools = tool_list();
        assert_eq!(tools.len(), 10);
        for t in &tools {
            let a = t.annotations.as_ref().expect("annotations");
            assert!(a.read_only_hint.is_some() && a.destructive_hint.is_some());
            assert_eq!(t.input_schema.get("type"), Some(&Value::from("object")));
        }
        let ro = |n: &str| {
            tools
                .iter()
                .find(|t| t.name == n)
                .unwrap()
                .annotations
                .as_ref()
                .unwrap()
                .read_only_hint
        };
        assert_eq!(ro("scan"), Some(true));
        assert_eq!(ro("sanitize"), Some(false));
    }

    #[test]
    fn prompts_cover_every_template() {
        let names: Vec<String> = prompt_list().into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["troubleshoot", "review-config", "review-security"]);
    }

    #[test]
    fn token_comparison() {
        let expected = digest(b"Bearer abc");
        assert!(token_matches(Some(b"Bearer abc"), &expected));
        assert!(!token_matches(Some(b"Bearer abd"), &expected));
        assert!(!token_matches(None, &expected));
    }

    #[test]
    fn bad_arguments_do_not_echo_values() {
        let mut args = JsonObject::new();
        args.insert("values".into(), Value::from("sk_live_secret"));
        args.insert("patterns".into(), Value::from(vec!["x"]));
        let err = parse_args::<TestAllowlistParams>(Some(args)).unwrap_err();
        assert!(!err.contains("sk_live_secret"), "{err}");
    }
}
