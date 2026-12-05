//! End-to-end tests of `scour-secrets mcp` (cargo feature `mcp`).
//!
//! The full behavioural suite is `mcp/test-direct.ts`, run against this
//! server with `SCOUR_SECRETS_MCP_SERVER_BIN`; these tests keep the protocol
//! surface covered by `cargo test` alone.
#![cfg(feature = "mcp")]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_scour-secrets");

struct Stdio_ {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Stdio_ {
    fn start(apps_dir: &std::path::Path) -> Self {
        let mut child = Command::new(BIN)
            .arg("mcp")
            .env("SCOUR_SECRETS_LOG", "error")
            .env("SCOUR_SECRETS_APPS_DIR", apps_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("server starts");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut s = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = s.request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "cargo-test", "version": "1" }
            }),
        );
        assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        s.notify("notifications/initialized");
        s
    }

    fn send(&mut self, msg: &Value) {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn notify(&mut self, method: &str) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method }));
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let mut line = String::new();
            assert!(
                self.stdout.read_line(&mut line).unwrap() > 0,
                "server closed stdout"
            );
            let msg: Value = serde_json::from_str(&line).expect("one JSON message per line");
            if msg["id"] == id {
                if let Some(err) = msg.get("error") {
                    return json!({ "error": err });
                }
                return msg["result"].clone();
            }
        }
    }

    fn call(&mut self, tool: &str, args: Value) -> Value {
        self.request("tools/call", json!({ "name": tool, "arguments": args }))
    }
}

impl Drop for Stdio_ {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn tools_are_annotated_and_typed() {
    let apps = tempfile::tempdir().unwrap();
    let mut s = Stdio_::start(apps.path());
    let tools = s.request("tools/list", json!({}));
    let tools = tools["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 10);
    let by_name = |n: &str| tools.iter().find(|t| t["name"] == n).unwrap().clone();
    assert_eq!(by_name("scan")["annotations"]["readOnlyHint"], true);
    assert_eq!(by_name("sanitize")["annotations"]["readOnlyHint"], false);
    assert_eq!(by_name("sanitize")["annotations"]["destructiveHint"], true);
    assert!(by_name("sanitize")["outputSchema"].is_object());
    assert!(by_name("sanitize")["inputSchema"]["properties"]["files"].is_object());
}

#[test]
fn sanitize_returns_text_and_structured_content() {
    let apps = tempfile::tempdir().unwrap();
    let mut s = Stdio_::start(apps.path());
    let r = s.call(
        "sanitize",
        json!({ "content": "contact alice@corp.example now" }),
    );
    assert_ne!(r["isError"], true, "{r}");
    let out = text(&r);
    assert!(!out.contains("alice@corp.example"), "{out}");
    assert!(out.contains("contact"), "{out}");
    assert_eq!(r["structuredContent"]["content"], out.as_str());
}

#[test]
fn errors_are_tool_results_without_the_rejected_value() {
    let apps = tempfile::tempdir().unwrap();
    let mut s = Stdio_::start(apps.path());
    let r = s.call(
        "test_allowlist",
        json!({ "patterns": ["*"], "values": "sk_live_should_not_echo" }),
    );
    assert_eq!(r["isError"], true);
    assert!(!text(&r).contains("sk_live_should_not_echo"));
    let r = s.call(
        "sanitize",
        json!({ "content": "x", "secrets_file": "/etc/passwd" }),
    );
    assert_eq!(r["isError"], true);
    assert!(text(&r).contains("relative"), "{}", text(&r));
}

#[test]
fn templates_are_prompts_over_sanitized_input() {
    let apps = tempfile::tempdir().unwrap();
    let mut s = Stdio_::start(apps.path());
    let list = s.request("prompts/list", json!({}));
    let names: Vec<&str> = list["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["troubleshoot", "review-config", "review-security"]);

    let got = s.request(
        "prompts/get",
        json!({
            "name": "troubleshoot",
            "arguments": { "content": "ERROR login failed for bob@corp.example" }
        }),
    );
    let msg = got["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(!msg.contains("bob@corp.example"), "{msg}");
    assert!(msg.contains("login failed"), "{msg}");

    let bad = s.request("prompts/get", json!({ "name": "nope" }));
    assert!(bad.get("error").is_some());
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_daemon(port: u16, token: &str) -> Daemon {
    let d = Daemon(
        Command::new(BIN)
            .args(["mcp", "--http", &port.to_string()])
            .env("SCOUR_SECRETS_LOG", "error")
            .env("SCOUR_SECRETS_MCP_HTTP_TOKEN", token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "daemon did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    d
}

/// One raw HTTP/1.1 POST; returns (status, body).
fn post(port: u16, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
fn http_requires_token_and_serves_stateless_2026_clients() {
    let port = free_port();
    let _d = start_daemon(port, "t0ken");
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "sanitize",
            "arguments": { "content": "ping carol@corp.example" },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": { "name": "c", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    })
    .to_string();
    let v2026 = [
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", "sanitize"),
    ];

    let (status, _) = post(port, &v2026, &call);
    assert_eq!(status, 401, "no token");
    let mut wrong = v2026.to_vec();
    wrong.push(("Authorization", "Bearer nope"));
    assert_eq!(post(port, &wrong, &call).0, 401, "wrong token");

    let mut good = v2026.to_vec();
    good.push(("Authorization", "Bearer t0ken"));
    // No initialize and no session: 2026-07-28 is stateless.
    let (status, body) = post(port, &good, &call);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("ping"), "{body}");
    assert!(!body.contains("carol@corp.example"), "{body}");

    let mut browser = good.clone();
    browser.push(("Origin", "https://evil.example"));
    assert_eq!(post(port, &browser, &call).0, 403, "browser origin refused");
}

#[test]
fn http_refuses_to_start_without_a_token() {
    let out = Command::new(BIN)
        .args(["mcp", "--http", &free_port().to_string()])
        .env_remove("SCOUR_SECRETS_MCP_HTTP_TOKEN")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SCOUR_SECRETS_MCP_HTTP_TOKEN"));
}
