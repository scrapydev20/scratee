//! End-to-end tests: spawn the compiled `scratee-mcp` binary and talk MCP to it
//! over piped `stdin`/`stdout`.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};

use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock, ErrorCode};
use rmcp::service::{RoleClient, RunningService, ServiceError};
use rmcp::transport::TokioChildProcess;
use rmcp::{ErrorData, ServiceExt};
use scratee_core::ExtractionResult;
use scratee_pdf::PdfExtractionResult;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_scratee-mcp");

const SAMPLE: &str = "# Incident CVE-2026-18421\n\nAfter EIP-1559 the `USDC` bridge hit \
                      `ERR_CONNECTION_RESET` — café ☕ ops 🚀 retried USDC.";

type Client = RunningService<RoleClient, ()>;

async fn connect() -> Client {
    let transport = match TokioChildProcess::builder(tokio::process::Command::new(BIN))
        .stderr(Stdio::null())
        .spawn()
    {
        Ok((t, _)) => t,
        Err(e) => panic!("spawn {BIN}: {e}"),
    };
    match ().serve(transport).await {
        Ok(c) => c,
        Err(e) => panic!("initialize failed: {e}"),
    }
}

async fn call(client: &Client, tool: &str, args: Value) -> Result<CallToolResult, ServiceError> {
    let Value::Object(args) = args else {
        panic!("arguments must be an object")
    };
    client
        .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(args))
        .await
}

fn text_of(result: &CallToolResult) -> String {
    assert_ne!(result.is_error, Some(true), "{result:?}");
    match result.content.first() {
        Some(ContentBlock::Text(t)) => t.text.clone(),
        other => panic!("expected text content, got {other:?}"),
    }
}

async fn call_ok<T: serde::de::DeserializeOwned>(client: &Client, tool: &str, args: Value) -> T {
    let result = match call(client, tool, args).await {
        Ok(r) => r,
        Err(e) => panic!("{tool} failed: {e}"),
    };
    let text = text_of(&result);
    match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => panic!("{e}: {text}"),
    }
}

async fn call_err(client: &Client, tool: &str, args: Value) -> ErrorData {
    match call(client, tool, args).await {
        Err(ServiceError::McpError(e)) => e,
        other => panic!("expected an MCP error from {tool}, got {other:?}"),
    }
}

async fn shutdown(client: Client) {
    if let Err(e) = client.cancel().await {
        panic!("{e}");
    }
}

/// A per-test scratch directory under the system temp dir.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("scratee-mcp-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("{e}");
        }
        Self(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        if let Err(e) = std::fs::write(&path, bytes) {
            panic!("{e}");
        }
        path_str(&path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[tokio::test]
async fn handshake_and_tool_discovery() {
    let client = connect().await;
    let info = client
        .peer_info()
        .and_then(|i| i.server_info.clone())
        .map(|s| s.name);
    assert_eq!(info.as_deref(), Some("scratee-mcp"));

    let tools = match client.list_all_tools().await {
        Ok(t) => t,
        Err(e) => panic!("{e}"),
    };
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    assert_eq!(names, ["engine_info", "extract_file", "extract_text"]);

    for tool in &tools {
        assert!(
            !tool.input_schema.is_empty(),
            "{} has an empty schema",
            tool.name
        );
        assert_eq!(tool.input_schema.get("type"), Some(&json!("object")));
        assert!(tool.description.as_deref().is_some_and(|d| !d.is_empty()));
    }
    for (name, required) in [("extract_text", "text"), ("extract_file", "path")] {
        let Some(tool) = tools.iter().find(|t| t.name == name) else {
            panic!("{name} missing")
        };
        let props = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object);
        let Some(props) = props else {
            panic!("{name} has no properties")
        };
        for field in [required, "top_k"] {
            let description = props
                .get(field)
                .and_then(|p| p.get("description"))
                .and_then(Value::as_str);
            assert!(
                description.is_some_and(|d| !d.is_empty()),
                "{name}.{field} lacks a description"
            );
        }
        assert_eq!(tool.input_schema.get("required"), Some(&json!([required])));
    }
    shutdown(client).await;
}

#[tokio::test]
async fn extract_text_over_stdio() {
    let client = connect().await;

    let r: ExtractionResult = call_ok(&client, "extract_text", json!({ "text": SAMPLE })).await;
    assert_eq!(r.input_bytes, SAMPLE.len());
    for want in ["CVE-2026-18421", "EIP-1559", "USDC", "ERR_CONNECTION_RESET"] {
        let Some(term) = r.terms.iter().find(|t| t.term == want) else {
            panic!("{want} missing: {:?}", r.terms)
        };
        for span in &term.spans {
            assert!(SAMPLE.is_char_boundary(span.start) && SAMPLE.is_char_boundary(span.end));
            assert_eq!(&SAMPLE[span.start..span.end], want);
        }
    }
    let usdc = r.terms.iter().find(|t| t.term == "USDC").map(|t| t.count);
    assert_eq!(usdc, Some(2));

    // top_k
    let top: ExtractionResult = call_ok(
        &client,
        "extract_text",
        json!({ "text": SAMPLE, "top_k": 2 }),
    )
    .await;
    assert_eq!(top.terms, r.terms[..2]);
    assert_eq!(top.metadata_tags.len(), 2);

    // Empty input.
    let empty: ExtractionResult = call_ok(&client, "extract_text", json!({ "text": "" })).await;
    assert_eq!(empty.input_bytes, 0);
    assert!(empty.terms.is_empty() && empty.metadata_tags.is_empty());

    // Over 2 MiB: an MCP error, and the server keeps serving.
    let big = "x".repeat(2 * 1024 * 1024 + 1);
    let e = call_err(&client, "extract_text", json!({ "text": big })).await;
    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
    assert!(e.message.contains("too large"), "{}", e.message);
    let again: ExtractionResult = call_ok(&client, "extract_text", json!({ "text": SAMPLE })).await;
    assert_eq!(again, r);

    // Wrong argument types: rmcp reports a tool-level error (`isError`)
    // that the agent can read, and the server keeps serving.
    match call(&client, "extract_text", json!({ "text": 5 })).await {
        Ok(r) => assert_eq!(r.is_error, Some(true), "{r:?}"),
        Err(ServiceError::McpError(e)) => assert_eq!(e.code, ErrorCode::INVALID_PARAMS),
        Err(e) => panic!("transport failure: {e}"),
    }
    let _: ExtractionResult = call_ok(&client, "extract_text", json!({ "text": "" })).await;

    shutdown(client).await;
}

#[tokio::test]
async fn extract_text_is_deterministic_over_stdio() {
    let client = connect().await;
    let args = json!({ "text": SAMPLE, "top_k": 4 });
    let a = match call(&client, "extract_text", args.clone()).await {
        Ok(r) => text_of(&r),
        Err(e) => panic!("{e}"),
    };
    let b = match call(&client, "extract_text", args).await {
        Ok(r) => text_of(&r),
        Err(e) => panic!("{e}"),
    };
    assert_eq!(a, b);
    shutdown(client).await;
}

#[tokio::test]
async fn extract_file_over_stdio() {
    let dir = TempDir::new("files");
    let client = connect().await;

    // Markdown.
    let md = dir.write("notes.md", SAMPLE.as_bytes());
    let r: ExtractionResult =
        call_ok(&client, "extract_file", json!({ "path": md, "top_k": 3 })).await;
    assert_eq!(r.input_bytes, SAMPLE.len());
    assert_eq!(r.terms.len(), 3);
    for t in &r.terms {
        for s in &t.spans {
            assert_eq!(SAMPLE[s.start..s.end].to_ascii_lowercase(), t.normalized);
        }
    }

    // A generated PDF.
    let bytes = match scratee_pdf::fixtures::text_pdf(&[
        "Patch CVE-2026-18421 before Friday.",
        "USDC bridge: ERR_CONNECTION_RESET",
    ]) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let pdf = dir.write("report.pdf", &bytes);
    let r: PdfExtractionResult = call_ok(&client, "extract_file", json!({ "path": pdf })).await;
    assert_eq!(r.summary.total_pages, 2);
    assert!(!r.summary.is_likely_scanned);
    let cve = r.summary.terms.iter().find(|t| t.term == "CVE-2026-18421");
    assert_eq!(cve.map(|t| t.pages.clone()), Some(vec![1]));
    let usdc = r.summary.terms.iter().find(|t| t.term == "USDC");
    assert_eq!(usdc.map(|t| t.pages.clone()), Some(vec![2]));

    // Missing file.
    let missing = path_str(&dir.0.join("nope.md"));
    let e = call_err(&client, "extract_file", json!({ "path": missing })).await;
    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
    assert!(e.message.contains("not found"), "{}", e.message);
    assert!(!e.message.contains("nope"), "{}", e.message);

    // Non-PDF bytes behind a .pdf extension.
    let corrupt = dir.write("broken.pdf", b"definitely not a pdf \x00\x01\x02");
    let e = call_err(&client, "extract_file", json!({ "path": corrupt })).await;
    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
    assert!(e.message.contains("invalid PDF"), "{}", e.message);

    // A truncated real PDF.
    let truncated = dir.write("truncated.pdf", &bytes[..bytes.len() / 2]);
    let e = call_err(&client, "extract_file", json!({ "path": truncated })).await;
    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);

    // Unsupported extension.
    let png = dir.write("image.png", &[0x89, b'P', b'N', b'G', 0x0d, 0x0a]);
    let e = call_err(&client, "extract_file", json!({ "path": png })).await;
    assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
    assert!(
        e.message.contains("unsupported file extension"),
        "{}",
        e.message
    );

    // The server survived every failure.
    let info: Value = call_ok(&client, "engine_info", json!({})).await;
    assert_eq!(info["profile"], "default-tech");

    shutdown(client).await;
}

#[tokio::test]
async fn engine_info_over_stdio() {
    let client = connect().await;
    let info: Value = call_ok(&client, "engine_info", json!({})).await;
    assert_eq!(
        info,
        json!({
            "engine_version": scratee_core::ENGINE_VERSION,
            "profile": "default-tech",
            "log_profile": "logs",
            "supported_extensions": [".md", ".mdx", ".txt", ".pdf", ".log"],
        })
    );
    shutdown(client).await;
}

#[tokio::test]
async fn extract_file_log_over_stdio() {
    let dir = TempDir::new("logs");
    let client = connect().await;
    let log = "2026-12-13T17:52:01.123Z \u{1b}[36mINFO\u{1b}[0m GET /health 200 OK\n\
               2026-12-13T17:52:02.000Z \u{1b}[31mERROR\u{1b}[0m — ✖ upstream ERR_CONNECTION_RESET\n\
               {\"level\":\"error\",\"message\":\"pod OOMKilled (SIGKILL)\",\"edge_location\":\"SJC\"}\n";
    let path = dir.write("deploy.log", log.as_bytes());

    let r: scratee_log::LogExtractionResult =
        call_ok(&client, "extract_file", json!({ "path": path })).await;
    assert_eq!(r.profile, "logs");
    assert_eq!((r.total_lines, r.json_lines_detected), (3, 1));
    let names: Vec<&str> = r.terms.iter().map(|t| t.term.as_str()).collect();
    assert_eq!(names, vec!["ERR_CONNECTION_RESET", "OOMKilled", "SIGKILL"]);
    let text = scratee_log::normalize_log(log).text;
    for t in &r.terms {
        for s in &t.spans {
            assert_eq!(text.get(s.start..s.end), Some(t.term.as_str()));
        }
    }

    let focused: scratee_log::LogExtractionResult = call_ok(
        &client,
        "extract_file",
        json!({ "path": path, "focus_failures": true, "top_k": 1 }),
    )
    .await;
    assert_eq!(focused.terms.len(), 1);
    assert_eq!(focused.processed_lines, 3);
    shutdown(client).await;
}

/// Raw frames: every byte the server writes to stdout must be a
/// newline-delimited JSON-RPC 2.0 message, and the process must exit
/// cleanly when stdin closes.
#[test]
fn stdout_carries_only_json_rpc() {
    let mut child = match StdCommand::new(BIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn {BIN}: {e}"),
    };
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        panic!("missing pipes")
    };
    let mut stdout = BufReader::new(stdout);

    // Owns stdin, so dropping it closes the pipe.
    let mut send = move |frame: Value| {
        let line = format!("{frame}\n");
        if let Err(e) = stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
        {
            panic!("{e}");
        }
    };
    let mut lines = Vec::new();
    let mut recv = |lines: &mut Vec<Value>| -> Value {
        let mut line = String::new();
        match stdout.read_line(&mut line) {
            Ok(0) => panic!("server closed stdout early"),
            Ok(_) => {}
            Err(e) => panic!("{e}"),
        }
        let value: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => panic!("non-JSON on stdout ({e}): {line:?}"),
        };
        assert_eq!(value["jsonrpc"], "2.0", "{line}");
        lines.push(value.clone());
        value
    };

    send(json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "raw-test", "version": "0" }
        }
    }));
    let init = recv(&mut lines);
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "scratee-mcp");

    send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    send(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
    let list = recv(&mut lines);
    assert_eq!(list["id"], 2);
    assert_eq!(list["result"]["tools"].as_array().map(Vec::len), Some(3));

    let call = |id: u64| {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": "extract_text", "arguments": { "text": SAMPLE } }
        })
    };
    send(call(3));
    let first = recv(&mut lines);
    send(call(4));
    let second = recv(&mut lines);
    assert_eq!(first["id"], 3);
    assert_eq!(second["id"], 4);
    assert_eq!(first["result"], second["result"]);
    assert_eq!(first["result"]["isError"], false);

    send(json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": { "name": "extract_file", "arguments": { "path": "missing.md" } }
    }));
    let error = recv(&mut lines);
    assert_eq!(error["id"], 5);
    assert_eq!(error["error"]["code"], -32602);

    // Closing stdin ends the session; nothing else may follow on stdout.
    drop(send);
    let mut rest = String::new();
    if let Err(e) = std::io::Read::read_to_string(&mut stdout, &mut rest) {
        panic!("{e}");
    }
    for line in rest.lines().filter(|l| !l.trim().is_empty()) {
        let value: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => panic!("non-JSON on stdout ({e}): {line:?}"),
        };
        assert_eq!(value["jsonrpc"], "2.0", "{line}");
    }
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => panic!("{e}"),
    };
    assert!(status.success(), "exit status {status}");
    assert_eq!(lines.len(), 5);
}
