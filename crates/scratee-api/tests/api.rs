//! HTTP-level tests: requests go through the full router (layers included)
//! with `tower::ServiceExt::oneshot`, no socket.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use scratee_api::{
    AppState, Health, MAX_BODY_BYTES, MAX_LOG_BODY_BYTES, MAX_PDF_BODY_BYTES,
    MAX_PDF_DECOMPRESSED_BYTES, VERSION, app,
};
use scratee_core::{ExtractionResult, Extractor};
use scratee_pdf::PdfExtractionResult;
use serde_json::{Value, json};
use tower::ServiceExt;

const SAMPLE: &str = include_str!("../../../fixtures/sample-doc.md");

fn router() -> Router {
    match AppState::new() {
        Ok(state) => app(state),
        Err(e) => panic!("embedded profiles must load: {e}"),
    }
}

/// Sends `request` and returns the status and raw body.
async fn send(request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let response = match router().oneshot(request).await {
        Ok(r) => r,
        Err(e) => match e {},
    };
    let status = response.status();
    let body = match to_bytes(response.into_body(), usize::MAX).await {
        Ok(b) => b.to_vec(),
        Err(e) => panic!("read body: {e}"),
    };
    (status, body)
}

fn post_json(body: impl Into<Body>) -> Request<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/extract")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.into());
    match request {
        Ok(r) => r,
        Err(e) => panic!("build request: {e}"),
    }
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> T {
    match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => panic!("bad JSON ({e}): {}", String::from_utf8_lossy(body)),
    }
}

async fn extract(payload: &Value) -> (StatusCode, Vec<u8>) {
    send(post_json(payload.to_string())).await
}

#[tokio::test]
async fn health_reports_ok_and_version() {
    let request = match Request::get("/health").body(Body::empty()) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    let (status, body) = send(request).await;
    assert_eq!(status, StatusCode::OK);
    let health: Health = parse(&body);
    assert_eq!(
        health,
        Health {
            status: "ok".to_owned(),
            version: VERSION.to_owned()
        }
    );
}

#[tokio::test]
async fn extract_returns_full_result_with_valid_spans() {
    let (status, body) = extract(&json!({ "text": SAMPLE })).await;
    assert_eq!(status, StatusCode::OK);
    let result: ExtractionResult = parse(&body);
    assert_eq!(result.profile, "default-tech");
    assert_eq!(result.engine_version, scratee_core::ENGINE_VERSION);
    assert_eq!(result.input_bytes, SAMPLE.len());
    assert_eq!(result.terms.first().map(|t| t.term.as_str()), Some("RAG"));
    for t in &result.terms {
        for s in &t.spans {
            assert_eq!(SAMPLE[s.start..s.end].to_ascii_lowercase(), t.normalized);
        }
    }
}

#[tokio::test]
async fn extract_with_top_k_truncates_terms_and_tags() {
    let (_, full) = extract(&json!({ "text": SAMPLE })).await;
    let full: ExtractionResult = parse(&full);
    assert!(full.terms.len() > 3);

    let (status, body) = extract(&json!({ "text": SAMPLE, "top_k": 3 })).await;
    assert_eq!(status, StatusCode::OK);
    let top: ExtractionResult = parse(&body);
    assert_eq!(top.terms, full.terms[..3]);
    assert_eq!(
        top.metadata_tags,
        scratee_core::scorer::metadata_tags(&top.terms)
    );
    assert!(top.metadata_tags.len() <= 3);

    let (_, body) = extract(&json!({ "text": SAMPLE, "top_k": 0 })).await;
    let none: ExtractionResult = parse(&body);
    assert!(none.terms.is_empty() && none.metadata_tags.is_empty());
}

#[tokio::test]
async fn empty_text_returns_empty_result() {
    let (status, body) = extract(&json!({ "text": "" })).await;
    assert_eq!(status, StatusCode::OK);
    let result: ExtractionResult = parse(&body);
    assert_eq!(result.input_bytes, 0);
    assert!(result.terms.is_empty());
    assert!(result.metadata_tags.is_empty());
}

#[tokio::test]
async fn oversized_payload_is_rejected_with_413() {
    let text = "a".repeat(MAX_BODY_BYTES + 1);
    let (status, body) = extract(&json!({ "text": text })).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let error: Value = parse(&body);
    assert!(error["error"].is_string(), "{error}");
}

#[tokio::test]
async fn payload_just_under_limit_is_accepted() {
    // `{"text":"…"}` adds 11 bytes of JSON around the text.
    let text = "word ".repeat((MAX_BODY_BYTES - 64) / 5);
    let (status, _) = extract(&json!({ "text": text })).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn malformed_requests_get_json_errors() {
    let cases: [(Request<Body>, StatusCode); 4] = [
        (post_json("{not json"), StatusCode::BAD_REQUEST),
        (
            post_json(json!({ "txt": "x" }).to_string()),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post_json(json!({ "text": "x", "top_k": -1 }).to_string()),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            match Request::post("/v1/extract").body(Body::from("{\"text\":\"x\"}")) {
                Ok(r) => r,
                Err(e) => panic!("{e}"),
            },
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
    ];
    for (request, expected) in cases {
        let (status, body) = send(request).await;
        assert_eq!(status, expected);
        let error: Value = parse(&body);
        assert!(error["error"].is_string(), "{error}");
    }
}

#[tokio::test]
async fn unknown_route_and_wrong_method() {
    let request = match Request::get("/v1/extract").body(Body::empty()) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(send(request).await.0, StatusCode::METHOD_NOT_ALLOWED);
    let request = match Request::get("/nope").body(Body::empty()) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(send(request).await.0, StatusCode::NOT_FOUND);
}

// `POST /v1/extract/pdf`. PDFs are generated in code (`scratee_pdf::fixtures`).

const PDF_PAGES: [&str; 2] = [
    "Patch CVE-2026-
18421 before release.
The RAG pipeline ranks with BM25.",
    "café → ERR_CONNECTION_RESET in `retryWithBackoff()` and CVE-2026-18421.",
];

fn pdf(result: scratee_pdf::fixtures::FixtureResult) -> Vec<u8> {
    match result {
        Ok(bytes) => bytes,
        Err(e) => panic!("fixture build failed: {e}"),
    }
}

fn post_pdf(uri: &str, content_type: Option<&str>, body: Vec<u8>) -> Request<Body> {
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    match builder.body(Body::from(body)) {
        Ok(r) => r,
        Err(e) => panic!("build request: {e}"),
    }
}

async fn extract_pdf(body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    send(post_pdf("/v1/extract/pdf", Some("application/pdf"), body)).await
}

fn assert_json_error(status: StatusCode, body: &[u8], expected: StatusCode) -> String {
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(body));
    let error: Value = parse(body);
    match error["error"].as_str() {
        Some(message) => message.to_owned(),
        None => panic!("no error message: {error}"),
    }
}

#[tokio::test]
async fn pdf_valid_returns_200_with_pages_and_summary() {
    let bytes = pdf(scratee_pdf::fixtures::unicode_text_pdf(&PDF_PAGES));
    let (status, body) = extract_pdf(bytes.clone()).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let result: PdfExtractionResult = parse(&body);

    let expected = match Extractor::default_tech() {
        Ok(e) => scratee_pdf::extract_pdf_bytes(&bytes, &e, None),
        Err(e) => panic!("{e}"),
    };
    assert_eq!(Ok(&result), expected.as_ref().map_err(ToString::to_string));

    assert_eq!(result.profile, "default-tech");
    assert_eq!(result.summary.total_pages, 2);
    assert!(!result.summary.is_likely_scanned);
    let cve = result
        .summary
        .terms
        .iter()
        .find(|t| t.term == "CVE-2026-18421")
        .map(|t| t.pages.clone());
    assert_eq!(cve, Some(vec![1, 2]));

    let texts = match scratee_pdf::read_pdf_text(&bytes, &scratee_pdf::PdfOptions::default()) {
        Ok(t) => t,
        Err(e) => panic!("{e}"),
    };
    for page in &result.pages {
        let text = &texts[page.page_number as usize - 1];
        for t in &page.terms {
            for s in &t.spans {
                assert_eq!(text[s.start..s.end].to_ascii_lowercase(), t.normalized);
            }
        }
    }
}

#[tokio::test]
async fn pdf_accepts_octet_stream_and_content_type_parameters() {
    let bytes = pdf(scratee_pdf::fixtures::text_pdf(&["RAG"]));
    for ct in [
        "application/octet-stream",
        "Application/PDF; charset=binary",
    ] {
        let (status, _) = send(post_pdf("/v1/extract/pdf", Some(ct), bytes.clone())).await;
        assert_eq!(status, StatusCode::OK, "{ct}");
    }
}

#[tokio::test]
async fn pdf_top_k_query_truncates() {
    let bytes = pdf(scratee_pdf::fixtures::unicode_text_pdf(&PDF_PAGES));
    let (status, body) = send(post_pdf(
        "/v1/extract/pdf?top_k=1",
        Some("application/pdf"),
        bytes,
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: PdfExtractionResult = parse(&body);
    assert_eq!(result.summary.terms.len(), 1);
    assert_eq!(result.summary.metadata_tags.len(), 1);
    assert!(result.pages.iter().all(|p| p.terms.len() == 1));
}

#[tokio::test]
async fn pdf_scanned_returns_200_with_flag() {
    let (status, body) = extract_pdf(pdf(scratee_pdf::fixtures::image_only_pdf(2))).await;
    assert_eq!(status, StatusCode::OK);
    let result: PdfExtractionResult = parse(&body);
    assert!(result.summary.is_likely_scanned);
    assert!(result.summary.terms.is_empty());
    assert_eq!(
        result.summary.warnings,
        vec![scratee_pdf::SCANNED_WARNING.to_owned()]
    );
}

#[tokio::test]
async fn pdf_invalid_bytes_return_400() {
    let valid = pdf(scratee_pdf::fixtures::text_pdf(&PDF_PAGES));
    let truncated = valid[..valid.len() / 2].to_vec();
    for body in [
        Vec::new(),
        b"just some text, not a PDF".to_vec(),
        vec![0xff; 1024],
        truncated,
    ] {
        let (status, response) = extract_pdf(body).await;
        let message = assert_json_error(status, &response, StatusCode::BAD_REQUEST);
        assert!(message.starts_with("invalid PDF"), "{message}");
    }
}

#[tokio::test]
async fn pdf_encrypted_returns_422() {
    let bytes = pdf(scratee_pdf::fixtures::encrypted_pdf(
        &PDF_PAGES,
        "user-secret",
    ));
    let (status, body) = extract_pdf(bytes).await;
    let message = assert_json_error(status, &body, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(message, "PDF is password-protected");
}

#[tokio::test]
async fn pdf_oversized_payload_returns_413() {
    let (status, body) = extract_pdf(vec![b'%'; MAX_PDF_BODY_BYTES + 1]).await;
    assert_json_error(status, &body, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn pdf_route_allows_bodies_over_the_json_limit() {
    // Over the 2 MiB `/v1/extract` cap but under the 10 MiB PDF cap.
    let page = "RAG and CVE-2026-18421 appear here. ".repeat(70_000);
    let bytes = pdf(scratee_pdf::fixtures::text_pdf(&[&page]));
    assert!(bytes.len() > MAX_BODY_BYTES && bytes.len() < MAX_PDF_BODY_BYTES);
    let (status, body) = extract_pdf(bytes).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let result: PdfExtractionResult = parse(&body);
    let rag = result.summary.terms.iter().find(|t| t.term == "RAG");
    assert_eq!(rag.map(|t| t.count), Some(70_000));
}

#[tokio::test]
async fn pdf_wrong_content_type_or_query_is_rejected() {
    let bytes = pdf(scratee_pdf::fixtures::text_pdf(&["RAG"]));
    for ct in [None, Some("application/json"), Some("text/plain")] {
        let (status, body) = send(post_pdf("/v1/extract/pdf", ct, bytes.clone())).await;
        assert_json_error(status, &body, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    for uri in ["/v1/extract/pdf?top_k=-1", "/v1/extract/pdf?unknown=1"] {
        let (status, body) = send(post_pdf(uri, Some("application/pdf"), bytes.clone())).await;
        assert_json_error(status, &body, StatusCode::BAD_REQUEST);
    }
    let request = match Request::get("/v1/extract/pdf").body(Body::empty()) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(send(request).await.0, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn pdf_decompression_bomb_returns_422() {
    // A small upload whose content inflates just past the API's 64 MiB
    // budget, well under the 256 MiB library default.
    let text = " ".repeat(MAX_PDF_DECOMPRESSED_BYTES + 1024);
    let bytes = pdf(scratee_pdf::fixtures::PdfBuilder::new()
        .compressed()
        .text_page(&text)
        .build());
    assert!(bytes.len() < MAX_PDF_BODY_BYTES, "{}", bytes.len());
    let (status, body) = extract_pdf(bytes).await;
    let message = assert_json_error(status, &body, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        message,
        format!(
            "PDF content exceeds the decompression limit of {MAX_PDF_DECOMPRESSED_BYTES} bytes"
        )
    );
}

// `POST /v1/extract/log`.

const CI_LOG: &str = concat!(
    "2026-12-13T17:52:01.123Z \u{1b}[36mINFO\u{1b}[0m GET /health 200 OK\n",
    "2026-12-13T17:52:02.000Z \u{1b}[31mERROR\u{1b}[0m upstream ERR_CONNECTION_RESET → retrying\n",
    r#"{"level":"error","message":"Container was OOMKilled (SIGKILL)","trace_id":"t_9f2c","edge_location":"SJC"}"#,
    "\n",
    "src/app.ts(4,7): error TS2322: Type 'string' is not assignable to type 'number'.\n",
);

fn post_log(body: impl Into<Body>) -> Request<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/extract/log")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.into());
    match request {
        Ok(r) => r,
        Err(e) => panic!("build request: {e}"),
    }
}

async fn extract_log(payload: &Value) -> (StatusCode, Vec<u8>) {
    send(post_log(payload.to_string())).await
}

fn logs_extractor() -> Extractor {
    match Extractor::logs() {
        Ok(e) => e,
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn log_extract_matches_scratee_log_with_valid_spans() {
    let (status, body) = extract_log(&json!({ "text": CI_LOG })).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let result: scratee_log::LogExtractionResult = parse(&body);
    let direct = scratee_log::extract_log_str(
        &logs_extractor(),
        CI_LOG,
        scratee_log::LogOptions::default(),
    );
    assert_eq!(Ok(&result), direct.as_ref().map_err(ToString::to_string));

    assert_eq!(result.profile, "logs");
    assert_eq!(result.total_lines, 4);
    assert_eq!(result.json_lines_detected, 1);
    assert!(result.ansi_stripped);
    let names: Vec<&str> = result.terms.iter().map(|t| t.term.as_str()).collect();
    for want in ["ERR_CONNECTION_RESET", "OOMKilled", "SIGKILL", "TS2322"] {
        assert!(names.contains(&want), "{want} missing: {names:?}");
    }
    for unwanted in ["INFO", "ERROR", "GET", "trace_id", "SJC"] {
        assert!(!names.contains(&unwanted), "{unwanted} leaked: {names:?}");
    }
    let text = scratee_log::normalize_log(CI_LOG).text;
    for t in &result.terms {
        for s in &t.spans {
            assert_eq!(text.get(s.start..s.end), Some(t.term.as_str()));
        }
    }
}

#[tokio::test]
async fn log_top_k_and_focus_failures() {
    let mut log = String::new();
    for i in 1..=300 {
        log.push_str(&format!("INFO heartbeat RAG_{i}\n"));
    }
    log.push_str("FATAL worker crashed: SIGSEGV\n");
    for i in 302..=600 {
        log.push_str(&format!("INFO heartbeat RAG_{i}\n"));
    }

    let (status, body) =
        extract_log(&json!({ "text": log, "top_k": 2, "focus_failures": true })).await;
    assert_eq!(status, StatusCode::OK);
    let result: scratee_log::LogExtractionResult = parse(&body);
    assert_eq!(result.total_lines, 600);
    assert_eq!(result.processed_lines, 7);
    assert_eq!(result.terms.len(), 2);
    assert_eq!(result.terms[0].term, "SIGSEGV");
    assert_eq!(result.terms[0].lines, vec![301]);
    assert_eq!(result.metadata_tags.len(), 2);

    let (_, body) = extract_log(&json!({ "text": log, "focus_failures": false })).await;
    let all: scratee_log::LogExtractionResult = parse(&body);
    assert_eq!(all.processed_lines, 600);
    assert_eq!(all.terms.len(), 600);
}

#[tokio::test]
async fn log_is_deterministic() {
    let payload = json!({ "text": CI_LOG, "focus_failures": true });
    let (_, a) = extract_log(&payload).await;
    let (_, b) = extract_log(&payload).await;
    assert!(!a.is_empty());
    assert_eq!(a, b);
}

#[tokio::test]
async fn log_body_limit_is_5_mib() {
    // Over the 2 MiB `/v1/extract` cap but under the 5 MiB log cap.
    let line = "2026-12-13T17:52:01Z INFO ok ECONNRESET\n";
    let text = line.repeat((3 * 1024 * 1024) / line.len());
    assert!(text.len() > MAX_BODY_BYTES && text.len() < MAX_LOG_BODY_BYTES);
    let (status, body) = extract_log(&json!({ "text": text })).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let result: scratee_log::LogExtractionResult = parse(&body);
    assert_eq!(
        result.terms.first().map(|t| t.term.as_str()),
        Some("ECONNRESET")
    );

    let text = "a".repeat(MAX_LOG_BODY_BYTES + 1);
    let (status, body) = extract_log(&json!({ "text": text })).await;
    assert_json_error(status, &body, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn log_malformed_requests_get_json_errors() {
    for (payload, expected) in [
        ("{not json".to_owned(), StatusCode::BAD_REQUEST),
        (
            json!({ "txt": "x" }).to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "text": "x", "focus_failures": "yes" }).to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "text": "x", "unknown": 1 }).to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, body) = send(post_log(payload)).await;
        assert_json_error(status, &body, expected);
    }
    let request = match Request::get("/v1/extract/log").body(Body::empty()) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(send(request).await.0, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn log_include_fixes_returns_deduplicated_remediations() {
    let log = "ERROR OOMKilled exitCode=137\nERROR OOMKilled\nERROR ECONNRESET\n";
    let (status, body) = extract_log(&json!({ "text": log, "include_fixes": true })).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: Value = parse(&body);
    let rem = v["remediations"].as_object();
    assert!(
        rem.is_some_and(|m| m.contains_key("OOMKilled") && m.contains_key("ECONNRESET")),
        "{v}"
    );
    // Omitted when include_fixes is false or omitted.
    let (_, body_no_fix) = extract_log(&json!({ "text": log })).await;
    let v_no_fix: Value = parse(&body_no_fix);
    assert!(v_no_fix.get("remediations").is_none(), "{v_no_fix}");
}

#[tokio::test]
async fn markdown_route_still_uses_default_tech() {
    let (status, body) = extract(&json!({ "text": "SIGKILL and TS2322" })).await;
    assert_eq!(status, StatusCode::OK);
    let result: ExtractionResult = parse(&body);
    assert_eq!(result.profile, "default-tech");
    let ts = result.terms.iter().find(|t| t.term == "TS2322");
    assert_eq!(ts.map(|t| t.kind), Some(scratee_core::TermKind::Acronym));
    let sig = result.terms.iter().find(|t| t.term == "SIGKILL");
    assert_eq!(sig.map(|t| t.kind), Some(scratee_core::TermKind::ErrorCode));
}
