//! The report and `--findings` output match the JSON Schemas published in
//! `docs/schemas/`, and are the same whatever the thread count.
//!
//! The validator below covers the subset of JSON Schema those files use:
//! `$ref` (local), `type`, `const`, `required`, `properties`,
//! `additionalProperties`, `items`, `oneOf`, `minimum` and `pattern`.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn schema(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs/schemas")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn type_matches(ty: &str, v: &Value) -> bool {
    match ty {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "integer" => v.is_u64() || v.is_i64(),
        "number" => v.is_number(),
        other => panic!("schema uses unsupported type {other}"),
    }
}

/// Every violation of `s` by `v`, as `path: message`.
fn validate(root: &Value, s: &Value, v: &Value, at: &str, errs: &mut Vec<String>) {
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        let name = r.strip_prefix("#/$defs/").expect("local $ref only");
        return validate(root, &root["$defs"][name], v, at, errs);
    }
    if let Some(alts) = s.get("oneOf").and_then(Value::as_array) {
        let ok = alts
            .iter()
            .filter(|alt| {
                let mut e = Vec::new();
                validate(root, alt, v, at, &mut e);
                e.is_empty()
            })
            .count();
        if ok != 1 {
            errs.push(format!("{at}: matches {ok} of the oneOf branches"));
        }
        return;
    }
    if let Some(c) = s.get("const") {
        if c != v {
            errs.push(format!("{at}: expected {c}, got {v}"));
        }
    }
    if let Some(ty) = s.get("type") {
        let ok = match ty {
            Value::String(t) => type_matches(t, v),
            Value::Array(ts) => ts.iter().any(|t| type_matches(t.as_str().unwrap(), v)),
            _ => panic!("bad type"),
        };
        if !ok {
            errs.push(format!("{at}: expected type {ty}, got {v}"));
            return;
        }
    }
    if let (Some(min), Some(n)) = (s.get("minimum").and_then(Value::as_f64), v.as_f64()) {
        if n < min {
            errs.push(format!("{at}: {n} < {min}"));
        }
    }
    if let (Some(p), Some(text)) = (s.get("pattern").and_then(Value::as_str), v.as_str()) {
        if !regex::Regex::new(p).unwrap().is_match(text) {
            errs.push(format!("{at}: {text:?} does not match {p}"));
        }
    }
    if let Some(obj) = v.as_object() {
        for key in s
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if !obj.contains_key(key.as_str().unwrap()) {
                errs.push(format!("{at}: missing {key}"));
            }
        }
        let props = s.get("properties").and_then(Value::as_object);
        for (k, child) in obj {
            let sub = format!("{at}.{k}");
            match props.and_then(|p| p.get(k)) {
                Some(ps) => validate(root, ps, child, &sub, errs),
                None => match s.get("additionalProperties") {
                    Some(Value::Bool(false)) => errs.push(format!("{sub}: not allowed")),
                    Some(ap @ Value::Object(_)) => validate(root, ap, child, &sub, errs),
                    _ => {}
                },
            }
        }
    }
    if let (Some(items), Some(arr)) = (s.get("items"), v.as_array()) {
        for (i, item) in arr.iter().enumerate() {
            validate(root, items, item, &format!("{at}[{i}]"), errs);
        }
    }
}

fn assert_valid(schema_name: &str, v: &Value) {
    let s = schema(schema_name);
    let mut errs = Vec::new();
    validate(&s, &s, v, "$", &mut errs);
    assert!(errs.is_empty(), "{schema_name}: {errs:#?}\n{v:#}");
}

/// Run a sanitize over a small tree and return (report, findings lines).
fn run(dir: &Path, threads: &str, extra: &[&str]) -> (Value, Vec<Value>) {
    let out = dir.join(format!("out-{threads}"));
    let report = dir.join(format!("report-{threads}.json"));
    let findings = dir.join(format!("findings-{threads}.ndjson"));
    let cfg = dir.join("cfg");
    let status = Command::new(env!("CARGO_BIN_EXE_scour-secrets"))
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", &cfg)
        .env("APPDATA", &cfg)
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        .env_remove("SCOUR_SECRETS_CONFIG")
        .arg(dir.join("in"))
        .arg("-o")
        .arg(&out)
        .args(["--no-write-back", "--max-match-locations", "5"])
        .args(extra)
        .args(["--threads", threads, "--report"])
        .arg(&report)
        .arg("--findings")
        .arg(&findings)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let report: Value = serde_json::from_str(&fs::read_to_string(report).unwrap()).unwrap();
    let findings = fs::read_to_string(findings)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (report, findings)
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let input: PathBuf = dir.path().join("in");
    fs::create_dir_all(input.join("sub")).unwrap();
    for i in 0..12 {
        fs::write(
            input.join(format!("f{i:02}.log")),
            format!("ERROR user{i}@example.com from 10.0.0.{i}\nINFO ok\n"),
        )
        .unwrap();
    }
    fs::write(
        input.join("sub/app.json"),
        r#"{"password":"Hunter2Hunter2xx","host":"db.internal"}"#,
    )
    .unwrap();
    fs::write(input.join("sub/clean.txt"), "nothing to see\n").unwrap();
    dir
}

#[test]
fn report_and_findings_match_the_published_schemas() {
    let dir = fixture();
    let (report, findings) = run(dir.path(), "4", &["--extract-context"]);
    assert_valid("report-v1.schema.json", &report);
    assert!(
        report["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.get("log_context").is_some() && f.get("match_locations").is_some()),
        "fixture must exercise the optional fields: {report:#}"
    );
    for line in &findings {
        assert_valid("findings-v1.schema.json", line);
    }
    assert_eq!(findings.last().unwrap()["type"], "summary");
}

#[test]
fn report_and_findings_do_not_depend_on_the_thread_count() {
    let dir = fixture();
    // No --extract-context: its lines carry the (random) replacements.
    let (mut one, f1) = run(dir.path(), "1", &[]);
    let (mut many, f8) = run(dir.path(), "8", &[]);
    // Run-specific values: when it ran, how long it took, and the threads.
    for r in [&mut one, &mut many] {
        r["metadata"]["timestamp"] = Value::Null;
        r["metadata"]["threads"] = Value::Null;
        r["summary"]["duration_ms"] = Value::Null;
    }
    assert_eq!(
        serde_json::to_string(&one).unwrap(),
        serde_json::to_string(&many).unwrap()
    );
    assert_eq!(f1, f8);
}

#[test]
fn report_timestamp_is_rfc3339() {
    let dir = fixture();
    let (report, _) = run(dir.path(), "2", &[]);
    let ts = report["metadata"]["timestamp"].as_str().unwrap();
    assert!(
        regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            .unwrap()
            .is_match(ts),
        "{ts}"
    );
}
