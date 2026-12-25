//! `scratee-mcp`: a local Model Context Protocol server over `stdio` that exposes
//! `scratee-core`, `scratee-pdf` and `scratee-log` to AI coding agents.
//!
//! Tools:
//!
//! * `extract_text`: `{ "text", "top_k"? }` returns a
//!   `scratee_core::ExtractionResult` as JSON. Text is capped at
//!   [`MAX_TEXT_BYTES`].
//! * `extract_file`: `{ "path", "top_k"?, "focus_failures"? }` reads a `.md`,
//!   `.mdx` or `.txt` file (capped at [`MAX_TEXT_BYTES`]) and returns an
//!   `ExtractionResult`, a `.pdf` file (capped at [`MAX_PDF_BYTES`]) and
//!   returns a `scratee_pdf::PdfExtractionResult`, or a `.log` file (capped at
//!   [`MAX_LOG_BYTES`]) and returns a `scratee_log::LogExtractionResult` built
//!   with the embedded `logs` profile.
//! * `engine_info`: engine version, profiles and supported extensions.
//!
//! Each term's `spans` (and, for logs, `lines`) are capped at
//! [`output::DEFAULT_MAX_SPANS`] entries; `count` stays exact and a capped
//! term carries `"spans_truncated": true`. Pass `"all_spans": true` to
//! either extraction tool for the full arrays.
//!
//! The extractors are built once and shared by every call. File reads,
//! extraction and PDF parsing run on Tokio's blocking pool.
//!
//! `stdout` carries JSON-RPC frames only. This crate never prints to
//! `stdout` and never logs document text, file paths or extracted terms;
//! error messages carry neither.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData, ServerHandler, schemars, tool, tool_router};
use scratee_core::{ExtractionResult, Extractor};
use serde::{Deserialize, Serialize};

pub mod output;

use output::{CoreView, DEFAULT_MAX_SPANS, LogView, PdfView};

/// Maximum `extract_text` input, and maximum `.md`/`.mdx`/`.txt` file size:
/// 2 MiB.
pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum `.pdf` file size for `extract_file`: 10 MiB.
pub const MAX_PDF_BYTES: usize = 10 * 1024 * 1024;

/// Maximum `.log` file size for `extract_file`: 5 MiB.
pub const MAX_LOG_BYTES: usize = 5 * 1024 * 1024;

/// File extensions `extract_file` accepts (matched case-insensitively).
pub const SUPPORTED_EXTENSIONS: [&str; 5] = [".md", ".mdx", ".txt", ".pdf", ".log"];

/// Version of this crate, reported as the MCP server version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Server name reported during the MCP handshake.
pub const SERVER_NAME: &str = "scratee-mcp";

/// `extract_text` arguments.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtractTextParams {
    /// Markdown or plain text to extract technical terms from (at most
    /// 2 MiB of UTF-8). Returned spans are UTF-8 byte offsets into this
    /// exact string.
    #[schemars(
        description = "Markdown or plain text to extract technical terms from (at most 2 MiB of UTF-8). Returned spans are UTF-8 byte offsets into this exact string."
    )]
    pub text: String,
    /// Keep at most this many top-ranked terms (and their metadata tags).
    #[schemars(
        description = "Optional. Keep at most this many top-ranked terms (and their metadata tags). Omit to return every term."
    )]
    #[serde(default)]
    pub top_k: Option<usize>,
    /// Return every span of every term instead of the first 5.
    #[schemars(description = ALL_SPANS_DESCRIPTION)]
    #[serde(default)]
    pub all_spans: Option<bool>,
    /// Include a deduplicated `remediations` map of pre-verified fixes for
    /// known errors and advisories. Defaults to `false` for prose/document text.
    #[schemars(
        description = "Optional. When true, attach a deduplicated `remediations` object mapping canonical error/advisory terms to pre-verified, ready-to-apply root cause, fix steps, and verify_cmd. Default false for prose/document text."
    )]
    #[serde(default)]
    pub include_fixes: Option<bool>,
}

/// Schema description of the `all_spans` parameter.
const ALL_SPANS_DESCRIPTION: &str = "Optional. By default each term lists only its first 5 spans (and, for logs, lines); count stays exact and a capped term has \"spans_truncated\": true. Set true to return every span. Default false.";

/// The span cap for an `all_spans` argument.
fn span_cap(all_spans: Option<bool>) -> Option<usize> {
    (!all_spans.unwrap_or(false)).then_some(DEFAULT_MAX_SPANS)
}

/// `extract_file` arguments.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtractFileParams {
    /// Path to a local `.md`, `.mdx`, `.txt`, `.pdf` or `.log` file.
    #[schemars(
        description = "Path to a local .md, .mdx or .txt file (UTF-8, at most 2 MiB), .pdf file (at most 10 MiB) or .log file (CI/CD, build or platform log, at most 5 MiB). Prefer an absolute path; a relative path resolves against the server's working directory."
    )]
    pub path: String,
    /// Keep at most this many top-ranked terms.
    #[schemars(
        description = "Optional. Keep at most this many top-ranked terms (per page and in the document summary for PDFs). Omit to return every term."
    )]
    #[serde(default)]
    pub top_k: Option<usize>,
    /// For `.log` files: extract only failure lines and 3 lines around each.
    #[schemars(
        description = "Optional, .log files only. When true, extract only lines with failure markers (error, fatal, panic, exception, failed, killed, timeout, errno, exit code, traceback, ...) plus 3 lines of context on each side. Default false."
    )]
    #[serde(default)]
    pub focus_failures: Option<bool>,
    /// Return every span (and line) of every term instead of the first 5.
    #[schemars(description = ALL_SPANS_DESCRIPTION)]
    #[serde(default)]
    pub all_spans: Option<bool>,
    /// Include a deduplicated `remediations` map of pre-verified fixes.
    /// Defaults to `true` for `.log` files and `false` for prose/document files.
    #[schemars(
        description = "Optional. Include a deduplicated `remediations` map of pre-verified, ready-to-apply fixes keyed by canonical term. Defaults to true for .log files and false for .md/.mdx/.txt/.pdf files."
    )]
    #[serde(default)]
    pub include_fixes: Option<bool>,
}

/// `engine_info` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfo {
    /// `scratee-core` version.
    pub engine_version: String,
    /// Name of the extraction profile for text and PDF input.
    pub profile: String,
    /// Name of the extraction profile for `.log` files.
    pub log_profile: String,
    /// Extensions `extract_file` accepts.
    pub supported_extensions: Vec<String>,
}

/// How `extract_file` treats a path, chosen by its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    /// UTF-8 Markdown or plain text.
    Text,
    /// PDF document.
    Pdf,
    /// CI/CD, build or platform log.
    Log,
}

impl FileKind {
    fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "md" | "mdx" | "txt" => Some(Self::Text),
            "pdf" => Some(Self::Pdf),
            "log" => Some(Self::Log),
            _ => None,
        }
    }

    const fn max_bytes(self) -> usize {
        match self {
            Self::Text => MAX_TEXT_BYTES,
            Self::Pdf => MAX_PDF_BYTES,
            Self::Log => MAX_LOG_BYTES,
        }
    }
}

/// The MCP server. Cloning is cheap: the extractors are shared.
#[derive(Debug, Clone)]
pub struct ScrateeMcp {
    extractor: Arc<Extractor>,
    log_extractor: Arc<Extractor>,
    tool_router: ToolRouter<Self>,
}

impl ScrateeMcp {
    /// Builds a server around the embedded `default-tech` profile, and the
    /// embedded `logs` profile for `.log` files.
    ///
    /// # Errors
    ///
    /// Only if an embedded profile is invalid, which `scratee-core`'s tests
    /// rule out.
    pub fn new() -> scratee_core::Result<Self> {
        Ok(Self::with_extractors(
            Arc::new(Extractor::default_tech()?),
            Arc::new(Extractor::logs()?),
        ))
    }

    /// Builds a server around already-compiled extractors: `extractor` for
    /// text and PDF input, `log_extractor` for `.log` files.
    #[must_use]
    pub fn with_extractors(extractor: Arc<Extractor>, log_extractor: Arc<Extractor>) -> Self {
        Self {
            extractor,
            log_extractor,
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl ScrateeMcp {
    /// Extracts technical terms from inline text.
    #[tool(
        description = "Extract ranked technical terms (CVE/RUSTSEC/GHSA advisories, error/exit/status codes, K8s infra states, protocols, function symbols, config keys, CLI flags, identifiers, acronyms, technical phrases) from Markdown or plain text. Deterministic. Returns an ExtractionResult JSON object: { engine_version, profile, input_bytes, terms, metadata_tags, remediations? }. When include_fixes is true, `remediations` contains pre-verified, deterministic, ready-to-apply fixes (cause, fix, verify_cmd) keyed once per canonical error/advisory term. Spans are UTF-8 byte offsets into the input text; each term lists its first 5 spans unless all_spans is true. Input is limited to 2 MiB."
    )]
    pub async fn extract_text(
        &self,
        Parameters(params): Parameters<ExtractTextParams>,
    ) -> Result<CallToolResult, ErrorData> {
        check_size(params.text.len(), MAX_TEXT_BYTES)?;
        let extractor = Arc::clone(&self.extractor);
        let cap = span_cap(params.all_spans);
        let include_fixes = params.include_fixes.unwrap_or(false);
        run_blocking(move || {
            let result = extract_core(&extractor, &params.text, params.top_k);
            to_json(&CoreView::with_fixes(&result, cap, include_fixes))
        })
        .await
    }

    /// Extracts technical terms from a local file.
    #[tool(
        description = "Extract ranked technical terms from a local file (.md, .mdx, .txt, .pdf, or .log). .log files (CI/CD, build, K8s, Nginx, syslog, NDJSON, logfmt; ANSI colors handled, up to 5 MiB) use the logs profile and return a LogExtractionResult JSON object with a deduplicated `remediations` map enabled by default (override via include_fixes). `remediations` contains pre-verified, deterministic, ready-to-apply fixes (cause, fix, verify_cmd) keyed once per canonical term so calling agents can act directly without guessing. .md/.mdx/.txt files (up to 2 MiB) return ExtractionResult (include_fixes defaults to false), and .pdf files (up to 10 MiB) return PdfExtractionResult. Each term lists its first 5 spans (and lines) unless all_spans is true."
    )]
    pub async fn extract_file(
        &self,
        Parameters(params): Parameters<ExtractFileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let extractors = (Arc::clone(&self.extractor), Arc::clone(&self.log_extractor));
        run_blocking(move || {
            let options = scratee_log::LogOptions {
                focus_failures: params.focus_failures.unwrap_or(false),
                top_k: params.top_k,
            };
            extract_file_blocking(
                &extractors.0,
                &extractors.1,
                Path::new(&params.path),
                options,
                span_cap(params.all_spans),
                params.include_fixes,
            )
        })
        .await
    }

    /// Reports the engine version, profile and supported file types.
    #[tool(
        description = "Report the scratee-core engine version, the extraction profiles (for text/PDF and for .log files), and the file extensions extract_file supports."
    )]
    pub async fn engine_info(&self) -> Result<CallToolResult, ErrorData> {
        let info = EngineInfo {
            engine_version: scratee_core::ENGINE_VERSION.to_owned(),
            profile: self.extractor.profile().name.clone(),
            log_profile: self.log_extractor.profile().name.clone(),
            supported_extensions: SUPPORTED_EXTENSIONS.iter().map(|&e| e.to_owned()).collect(),
        };
        Ok(CallToolResult::success(vec![ContentBlock::text(to_json(
            &info,
        )?)]))
    }
}

#[rmcp::tool_handler(router = self.tool_router)]
impl ServerHandler for ScrateeMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(SERVER_NAME, VERSION))
            .with_instructions(
                "SCRATEE technical-term extraction and deterministic log triage. Use extract_text \
                 for inline Markdown or text, extract_file for local .md/.mdx/.txt/.pdf/.log \
                 files, and engine_info for the engine version and supported file types. For \
                 .log files (and when include_fixes is true), the response includes a deduplicated \
                 `remediations` map containing pre-verified, ready-to-apply fixes you can use \
                 directly.",
            )
    }
}

/// Runs `f` on the blocking pool and wraps its JSON in a tool result.
async fn run_blocking<F>(f: F) -> Result<CallToolResult, ErrorData>
where
    F: FnOnce() -> Result<String, ErrorData> + Send + 'static,
{
    let json = tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ErrorData::internal_error("extraction failed", None))??;
    Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
}

/// `scratee-core` extraction with optional `top_k` truncation.
fn extract_core(extractor: &Extractor, text: &str, top_k: Option<usize>) -> ExtractionResult {
    let mut result = extractor.extract(text);
    if let Some(k) = top_k {
        result.terms.truncate(k);
        result.metadata_tags = scratee_core::scorer::metadata_tags(&result.terms);
    }
    result
}

/// The synchronous body of `extract_file`. `options.top_k` and `cap` (the
/// span cap) apply to every file kind; `options.focus_failures` to `.log`
/// files only.
fn extract_file_blocking(
    extractor: &Extractor,
    log_extractor: &Extractor,
    path: &Path,
    options: scratee_log::LogOptions,
    cap: Option<usize>,
    include_fixes: Option<bool>,
) -> Result<String, ErrorData> {
    let top_k = options.top_k;
    let Some(kind) = FileKind::from_path(path) else {
        return Err(ErrorData::invalid_params(
            format!(
                "unsupported file extension: expected one of {}",
                SUPPORTED_EXTENSIONS.join(", ")
            ),
            Some(serde_json::json!({ "supported_extensions": SUPPORTED_EXTENSIONS })),
        ));
    };
    let bytes = read_capped(path, kind.max_bytes())?;
    match kind {
        FileKind::Text => {
            let text = String::from_utf8(bytes)
                .map_err(|_| ErrorData::invalid_params("file is not valid UTF-8 text", None))?;
            to_json(&CoreView::with_fixes(
                &extract_core(extractor, &text, top_k),
                cap,
                include_fixes.unwrap_or(false),
            ))
        }
        FileKind::Pdf => {
            // `ScrateePdfError` messages never contain document text or paths.
            let result =
                scratee_pdf::extract_pdf_bytes(&bytes, extractor, top_k).map_err(|e| match e {
                    scratee_pdf::ScrateePdfError::Extractor(_) => {
                        ErrorData::internal_error("extraction failed", None)
                    }
                    other => ErrorData::invalid_params(other.to_string(), None),
                })?;
            to_json(&PdfView::new(&result, cap))
        }
        FileKind::Log => {
            // Logs often hold stray bytes: decode lossily rather than fail.
            // `ScrateeLogError` messages never contain log text or paths.
            let result = scratee_log::extract_log_bytes(log_extractor, &bytes, options)
                .map_err(|_| ErrorData::internal_error("extraction failed", None))?;
            to_json(&LogView::with_fixes(
                &result,
                cap,
                include_fixes.unwrap_or(true),
            ))
        }
    }
}

/// Reads a regular file of at most `limit` bytes. The size is checked from
/// metadata first, and again while reading in case the file grew.
fn read_capped(path: &Path, limit: usize) -> Result<Vec<u8>, ErrorData> {
    let metadata = std::fs::metadata(path).map_err(io_error)?;
    if !metadata.is_file() {
        return Err(ErrorData::invalid_params(
            "path is not a regular file",
            None,
        ));
    }
    check_size(usize::try_from(metadata.len()).unwrap_or(usize::MAX), limit)?;
    let file = File::open(path).map_err(io_error)?;
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(cap).read_to_end(&mut bytes).map_err(io_error)?;
    check_size(bytes.len(), limit)?;
    Ok(bytes)
}

/// Rejects `actual` bytes over `limit` with an invalid-params error.
fn check_size(actual: usize, limit: usize) -> Result<(), ErrorData> {
    if actual > limit {
        return Err(ErrorData::invalid_params(
            format!("input too large: {actual} bytes exceeds the {limit}-byte limit"),
            Some(serde_json::json!({ "limit_bytes": limit, "actual_bytes": actual })),
        ));
    }
    Ok(())
}

/// An I/O failure as an MCP error, without the path.
fn io_error(err: io::Error) -> ErrorData {
    let message = match err.kind() {
        io::ErrorKind::NotFound => "file not found",
        io::ErrorKind::PermissionDenied => "permission denied reading file",
        io::ErrorKind::IsADirectory => "path is not a regular file",
        _ => "file could not be read",
    };
    ErrorData::invalid_params(message, None)
}

fn to_json<T: Serialize>(value: &T) -> Result<String, ErrorData> {
    serde_json::to_string(value)
        .map_err(|_| ErrorData::internal_error("failed to serialize result", None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::ErrorCode;
    use scratee_pdf::PdfExtractionResult;
    use std::path::PathBuf;

    const SAMPLE: &str = "# Patch CVE-2026-18421\n\nAfter EIP-1559, `USDC` transfers \
                          failed with `ERR_CONNECTION_RESET` in `retryWithBackoff()`. \
                          Café ☕ notes: USDC again.";

    fn server() -> ScrateeMcp {
        match ScrateeMcp::new() {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        }
    }

    fn text_of(result: &CallToolResult) -> &str {
        assert_eq!(result.is_error, Some(false));
        match result.content.first() {
            Some(ContentBlock::Text(t)) => &t.text,
            other => panic!("expected text content, got {other:?}"),
        }
    }

    fn parse<T: serde::de::DeserializeOwned>(result: &CallToolResult) -> T {
        let text = text_of(result);
        match serde_json::from_str(text) {
            Ok(v) => v,
            Err(e) => panic!("{e}: {text}"),
        }
    }

    fn ok(r: Result<CallToolResult, ErrorData>) -> CallToolResult {
        match r {
            Ok(v) => v,
            Err(e) => panic!("unexpected MCP error: {e:?}"),
        }
    }

    fn err(r: Result<CallToolResult, ErrorData>) -> ErrorData {
        match r {
            Ok(v) => panic!("expected MCP error, got {v:?}"),
            Err(e) => e,
        }
    }

    async fn text(text: &str, top_k: Option<usize>) -> Result<CallToolResult, ErrorData> {
        text_spans(text, top_k, None).await
    }

    async fn text_spans(
        text: &str,
        top_k: Option<usize>,
        all_spans: Option<bool>,
    ) -> Result<CallToolResult, ErrorData> {
        server()
            .extract_text(Parameters(ExtractTextParams {
                text: text.to_owned(),
                top_k,
                all_spans,
                include_fixes: None,
            }))
            .await
    }

    async fn file(path: &Path, top_k: Option<usize>) -> Result<CallToolResult, ErrorData> {
        log_file(path, top_k, None).await
    }

    async fn log_file(
        path: &Path,
        top_k: Option<usize>,
        focus_failures: Option<bool>,
    ) -> Result<CallToolResult, ErrorData> {
        file_spans(path, top_k, focus_failures, None).await
    }

    async fn file_spans(
        path: &Path,
        top_k: Option<usize>,
        focus_failures: Option<bool>,
        all_spans: Option<bool>,
    ) -> Result<CallToolResult, ErrorData> {
        server()
            .extract_file(Parameters(ExtractFileParams {
                path: path.to_string_lossy().into_owned(),
                top_k,
                focus_failures,
                all_spans,
                include_fixes: None,
            }))
            .await
    }

    /// A per-test scratch directory under the system temp dir.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("scratee-mcp-unit-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            if let Err(e) = std::fs::create_dir_all(&dir) {
                panic!("{e}");
            }
            Self(dir)
        }

        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            if let Err(e) = std::fs::write(&path, bytes) {
                panic!("{e}");
            }
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn extract_text_finds_identifiers_with_exact_spans() {
        let r: ExtractionResult = parse(&ok(text(SAMPLE, None).await));
        assert_eq!(r.input_bytes, SAMPLE.len());
        for want in ["CVE-2026-18421", "EIP-1559", "USDC", "ERR_CONNECTION_RESET"] {
            let Some(term) = r.terms.iter().find(|t| t.term == want) else {
                panic!("{want} missing: {:?}", r.terms)
            };
            assert!(!term.spans.is_empty());
            for span in &term.spans {
                assert!(SAMPLE.is_char_boundary(span.start) && SAMPLE.is_char_boundary(span.end));
                assert_eq!(&SAMPLE[span.start..span.end], want);
            }
        }
        // Matches scratee-core exactly.
        let core = server().extractor.extract(SAMPLE);
        assert_eq!(r, core);
    }

    #[tokio::test]
    async fn extract_text_top_k_truncates_terms_and_tags() {
        let full: ExtractionResult = parse(&ok(text(SAMPLE, None).await));
        assert!(full.terms.len() > 2);
        let top: ExtractionResult = parse(&ok(text(SAMPLE, Some(2)).await));
        assert_eq!(top.terms, full.terms[..2]);
        assert_eq!(
            top.metadata_tags,
            scratee_core::scorer::metadata_tags(&top.terms)
        );
        let none: ExtractionResult = parse(&ok(text(SAMPLE, Some(0)).await));
        assert!(none.terms.is_empty() && none.metadata_tags.is_empty());
    }

    #[tokio::test]
    async fn extract_text_empty_input() {
        let r: ExtractionResult = parse(&ok(text("", None).await));
        assert_eq!(r.input_bytes, 0);
        assert!(r.terms.is_empty() && r.metadata_tags.is_empty());
        assert_eq!(r.profile, "default-tech");
    }

    #[tokio::test]
    async fn extract_text_size_limit_is_inclusive() {
        let at_limit = "a ".repeat(MAX_TEXT_BYTES / 2);
        assert_eq!(at_limit.len(), MAX_TEXT_BYTES);
        let _ = ok(text(&at_limit, Some(1)).await);

        let over = "a".repeat(MAX_TEXT_BYTES + 1);
        let e = err(text(&over, None).await);
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(e.message.contains("too large"), "{}", e.message);
    }

    #[tokio::test]
    async fn extract_text_is_deterministic() {
        let a = ok(text(SAMPLE, Some(3)).await);
        let b = ok(text(SAMPLE, Some(3)).await);
        assert_eq!(text_of(&a), text_of(&b));
    }

    #[tokio::test]
    async fn extract_file_markdown_and_txt() {
        let dir = TempDir::new("md");
        for name in ["doc.md", "doc.MDX", "doc.txt"] {
            let path = dir.write(name, SAMPLE.as_bytes());
            let r: ExtractionResult = parse(&ok(file(&path, Some(5)).await));
            assert_eq!(r.input_bytes, SAMPLE.len());
            assert_eq!(r.terms.len(), 5);
            for t in &r.terms {
                for s in &t.spans {
                    assert_eq!(SAMPLE[s.start..s.end].to_ascii_lowercase(), t.normalized);
                }
            }
        }
    }

    #[tokio::test]
    async fn extract_file_pdf() {
        let dir = TempDir::new("pdf");
        let bytes = match scratee_pdf::fixtures::text_pdf(&[
            "Patch CVE-2026-18421 now.",
            "USDC and EIP-1559",
        ]) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        };
        let path = dir.write("doc.PDF", &bytes);
        let r: PdfExtractionResult = parse(&ok(file(&path, None).await));
        assert_eq!(r.summary.total_pages, 2);
        assert_eq!(r.pages.len(), 2);
        let terms: Vec<&str> = r.summary.terms.iter().map(|t| t.term.as_str()).collect();
        for want in ["CVE-2026-18421", "USDC", "EIP-1559"] {
            assert!(terms.contains(&want), "{want} missing: {terms:?}");
        }
        let direct = match scratee_pdf::extract_pdf_bytes(&bytes, &server().extractor, None) {
            Ok(v) => v,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(r, direct);
    }

    #[tokio::test]
    async fn extract_file_errors_are_clean_and_path_free() {
        let dir = TempDir::new("errors");
        let missing = dir.0.join("secret-name-missing.md");
        let corrupt = dir.write(
            "secret-name-corrupt.pdf",
            b"%PDF-1.7 this is not really a pdf",
        );
        let image = dir.write("secret-name.png", &[0x89, b'P', b'N', b'G']);
        let binary = dir.write("secret-name-binary.txt", &[0xff, 0xfe, 0x00]);
        let subdir = dir.0.join("secret-name-dir.md");
        if let Err(e) = std::fs::create_dir(&subdir) {
            panic!("{e}");
        }

        for (path, needle) in [
            (&missing, "not found"),
            (&corrupt, "PDF"),
            (&image, "unsupported file extension"),
            (&binary, "UTF-8"),
            (&subdir, "not a regular file"),
        ] {
            let e = err(file(path, None).await);
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{}", e.message);
            assert!(e.message.contains(needle), "{}", e.message);
            assert!(!e.message.contains("secret-name"), "{}", e.message);
        }
    }

    #[tokio::test]
    async fn extract_file_rejects_oversized_files() {
        let dir = TempDir::new("big");
        let md = dir.write("big.md", &vec![b'a'; MAX_TEXT_BYTES + 1]);
        let e = err(file(&md, None).await);
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(e.message.contains("too large"), "{}", e.message);

        let pdf = dir.write("big.pdf", &vec![b'a'; MAX_PDF_BYTES + 1]);
        let e = err(file(&pdf, None).await);
        assert!(
            e.message.contains(&MAX_PDF_BYTES.to_string()),
            "{}",
            e.message
        );
    }

    #[tokio::test]
    async fn engine_info_reports_profile_and_extensions() {
        let info: EngineInfo = parse(&ok(server().engine_info().await));
        assert_eq!(
            info,
            EngineInfo {
                engine_version: scratee_core::ENGINE_VERSION.to_owned(),
                profile: "default-tech".to_owned(),
                log_profile: "logs".to_owned(),
                supported_extensions: vec![
                    ".md".to_owned(),
                    ".mdx".to_owned(),
                    ".txt".to_owned(),
                    ".pdf".to_owned(),
                    ".log".to_owned(),
                ],
            }
        );
    }

    const CI_LOG: &str = "2026-12-13T17:52:01.123Z \u{1b}[36mINFO\u{1b}[0m GET /health 200 OK\n\
        2026-12-13T17:52:02.000Z \u{1b}[31mERROR\u{1b}[0m upstream ERR_CONNECTION_RESET → retrying\n\
        {\"level\":\"error\",\"message\":\"Container was OOMKilled (SIGKILL)\",\"trace_id\":\"t_9f2c\"}\n\
        src/app.ts(4,7): error TS2322: Type 'string' is not assignable to type 'number'.\n";

    #[tokio::test]
    async fn extract_file_log_uses_logs_profile() {
        let dir = TempDir::new("log");
        let path = dir.write("build.LOG", CI_LOG.as_bytes());
        let r: scratee_log::LogExtractionResult = parse(&ok(file(&path, None).await));
        let direct = scratee_log::extract_log_str(
            &server().log_extractor,
            CI_LOG,
            scratee_log::LogOptions::default(),
        );
        assert_eq!(Ok(&r), direct.as_ref().map_err(ToString::to_string));
        assert_eq!(r.profile, "logs");
        assert_eq!((r.total_lines, r.json_lines_detected), (4, 1));
        assert!(r.ansi_stripped);
        let names: Vec<&str> = r.terms.iter().map(|t| t.term.as_str()).collect();
        for want in ["ERR_CONNECTION_RESET", "OOMKilled", "SIGKILL", "TS2322"] {
            assert!(names.contains(&want), "{want} missing: {names:?}");
        }
        assert!(!names.contains(&"INFO") && !names.contains(&"trace_id"));
        let text = scratee_log::normalize_log(CI_LOG).text;
        for t in &r.terms {
            for s in &t.spans {
                assert_eq!(text.get(s.start..s.end), Some(t.term.as_str()));
            }
        }
    }

    #[tokio::test]
    async fn extract_file_log_focus_failures_top_k_and_invalid_utf8() {
        let dir = TempDir::new("log-focus");
        let mut log = Vec::new();
        for i in 1..=40 {
            log.extend_from_slice(format!("INFO tick RAG_{i}\n").as_bytes());
        }
        log.extend_from_slice(b"\xff\xfe FATAL worker crashed: SIGSEGV\n");
        for i in 42..=80 {
            log.extend_from_slice(format!("INFO tick RAG_{i}\n").as_bytes());
        }
        let path = dir.write("worker.log", &log);

        let r: scratee_log::LogExtractionResult =
            parse(&ok(log_file(&path, Some(3), Some(true)).await));
        assert_eq!((r.total_lines, r.processed_lines), (80, 7));
        assert_eq!(r.input_bytes, log.len());
        assert_eq!(r.terms.len(), 3);
        assert_eq!(r.terms[0].term, "SIGSEGV");
        assert_eq!(r.terms[0].lines, vec![41]);

        let all: scratee_log::LogExtractionResult = parse(&ok(log_file(&path, None, None).await));
        assert_eq!(all.processed_lines, 80);
        // `focus_failures` is ignored for non-log files.
        let md = dir.write("doc.md", SAMPLE.as_bytes());
        let a = ok(log_file(&md, None, Some(true)).await);
        let b = ok(file(&md, None).await);
        assert_eq!(text_of(&a), text_of(&b));
    }

    #[tokio::test]
    async fn extract_file_rejects_oversized_logs() {
        let dir = TempDir::new("big-log");
        let path = dir.write("big.log", &vec![b'a'; MAX_LOG_BYTES + 1]);
        let e = err(file(&path, None).await);
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(
            e.message.contains(&MAX_LOG_BYTES.to_string()),
            "{}",
            e.message
        );
        assert!(!e.message.contains("big.log"), "{}", e.message);
    }

    #[test]
    fn file_kind_detection() {
        assert_eq!(
            FileKind::from_path(Path::new("a/b.Md")),
            Some(FileKind::Text)
        );
        assert_eq!(FileKind::from_path(Path::new("b.pDf")), Some(FileKind::Pdf));
        assert_eq!(
            FileKind::from_path(Path::new("ci/b.LOG")),
            Some(FileKind::Log)
        );
        assert_eq!(FileKind::from_path(Path::new("b.png")), None);
        assert_eq!(FileKind::from_path(Path::new("README")), None);
        assert_eq!(FileKind::from_path(Path::new("")), None);
    }

    /// `RAG` 8 times after multi-byte text, `TLS` once.
    fn repeated() -> String {
        format!("Café ☕ TLS {}", "RAG → ".repeat(8))
    }

    #[tokio::test]
    async fn extract_file_log_deduplicates_remediations_and_respects_include_fixes() {
        let dir = TempDir::new("log-remediations");
        let noisy = "2026-12-24T20:14:01Z ERROR pod OOMKilled exitCode=137\n\
                     2026-12-24T20:14:02Z ERROR pod OOMKilled exitCode=137\n\
                     2026-12-24T20:14:03Z ERROR pod OOMKilled\n\
                     2026-12-24T20:14:04Z ERROR upstream ECONNRESET\n\
                     2026-12-24T20:14:05Z ERROR upstream ECONNRESET\n\
                     2026-12-24T20:14:06Z ERROR advisory CVE-2024-3094\n\
                     2026-12-24T20:14:07Z ERROR advisory CVE-2024-3094\n";
        let path = dir.write("noisy.log", noisy.as_bytes());

        // Default for .log files: include_fixes = true, deduplicated by canonical term.
        let v: serde_json::Value = parse(&ok(file(&path, None).await));
        let rem = v["remediations"].as_object();
        let Some(rem) = rem else {
            panic!("expected remediations map on .log response: {v}");
        };
        assert!(rem.contains_key("OOMKilled"), "{rem:?}");
        assert!(rem.contains_key("ECONNRESET"), "{rem:?}");
        assert!(rem.contains_key("CVE-2024-3094"), "{rem:?}");
        assert!(rem["OOMKilled"]["cause"].is_string());
        assert!(rem["OOMKilled"]["fix"].is_string());
        // Deduplicated: repeated occurrences produce one map entry per term.
        assert_eq!(rem.keys().filter(|k| k.as_str() == "OOMKilled").count(), 1);

        // Explicit include_fixes = false omits remediations.
        let off: serde_json::Value = parse(&ok(server()
            .extract_file(Parameters(ExtractFileParams {
                path: path.to_string_lossy().into_owned(),
                top_k: None,
                focus_failures: None,
                all_spans: None,
                include_fixes: Some(false),
            }))
            .await));
        assert!(off.get("remediations").is_none(), "{off}");

        // For extract_text, include_fixes defaults to false and can be opted in.
        let prose_off: serde_json::Value = parse(&ok(text("Hit ECONNRESET", None).await));
        assert!(prose_off.get("remediations").is_none(), "{prose_off}");
        let prose_on: serde_json::Value = parse(&ok(server()
            .extract_text(Parameters(ExtractTextParams {
                text: "Hit ECONNRESET twice: ECONNRESET".to_owned(),
                top_k: None,
                all_spans: None,
                include_fixes: Some(true),
            }))
            .await));
        assert!(
            prose_on["remediations"]
                .as_object()
                .is_some_and(|m| m.contains_key("ECONNRESET")),
            "{prose_on}"
        );
    }

    #[tokio::test]
    async fn extract_text_caps_spans_by_default() {
        let input = repeated();
        let v: serde_json::Value = parse(&ok(text(&input, None).await));
        let rag = &v["terms"][0];
        assert_eq!(rag["term"], "RAG");
        assert_eq!(rag["count"], 8);
        assert_eq!(rag["spans_truncated"], true);
        let spans = rag["spans"].as_array().cloned().unwrap_or_default();
        assert_eq!(spans.len(), DEFAULT_MAX_SPANS);
        for s in &spans {
            let start = usize::try_from(s["start"].as_u64().unwrap_or(0)).unwrap_or(0);
            let end = usize::try_from(s["end"].as_u64().unwrap_or(0)).unwrap_or(0);
            assert_eq!(input.get(start..end), Some("RAG"));
        }
        let tls = v["terms"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["term"] == "TLS").cloned())
            .unwrap_or_default();
        assert!(tls.get("spans_truncated").is_none(), "{tls}");

        // `all_spans` returns the full, uncapped `ExtractionResult`.
        let full = ok(text_spans(&input, None, Some(true)).await);
        let expected = server().extractor.extract(&input);
        assert_eq!(text_of(&full), to_json(&expected).unwrap_or_default());
        assert!(!text_of(&full).contains("spans_truncated"));
        let r: ExtractionResult = parse(&full);
        assert_eq!(r.terms[0].spans.len(), 8);
    }

    #[tokio::test]
    async fn extract_file_caps_spans_and_log_lines() {
        let dir = TempDir::new("cap");
        let md = dir.write("a.md", repeated().as_bytes());
        let v: serde_json::Value = parse(&ok(file(&md, None).await));
        assert_eq!(v["terms"][0]["spans"].as_array().map(Vec::len), Some(5));
        assert_eq!(v["terms"][0]["spans_truncated"], true);
        let v: serde_json::Value = parse(&ok(file_spans(&md, None, None, Some(true)).await));
        assert_eq!(v["terms"][0]["spans"].as_array().map(Vec::len), Some(8));

        let log: String = (1..=7)
            .map(|i| format!("step {i} failed: ETIMEDOUT\n"))
            .collect();
        let path = dir.write("ci.log", log.as_bytes());
        let v: serde_json::Value = parse(&ok(file(&path, None).await));
        let t = &v["terms"][0];
        assert_eq!(t["term"], "ETIMEDOUT");
        assert_eq!(t["count"], 7);
        assert_eq!(t["lines"], serde_json::json!([1, 2, 3, 4, 5]));
        assert_eq!(t["spans_truncated"], true);
        let v: serde_json::Value = parse(&ok(file_spans(&path, None, None, Some(true)).await));
        assert_eq!(v["terms"][0]["lines"].as_array().map(Vec::len), Some(7));

        let pdf_path = dir.write(
            "a.pdf",
            &scratee_pdf::fixtures::text_pdf(&[&repeated()]).unwrap_or_default(),
        );
        let v: serde_json::Value = parse(&ok(file(&pdf_path, None).await));
        let page_term = &v["pages"][0]["terms"][0];
        assert_eq!(page_term["count"], 8);
        assert_eq!(page_term["spans"].as_array().map(Vec::len), Some(5));
        assert_eq!(v["summary"]["terms"][0]["count"], 8);
    }

    #[test]
    fn tools_have_descriptions_and_schemas() {
        let tools = ScrateeMcp::tool_router().list_all();
        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort_unstable();
        assert_eq!(names, ["engine_info", "extract_file", "extract_text"]);
        for tool in &tools {
            assert!(tool.description.as_deref().is_some_and(|d| !d.is_empty()));
            assert_eq!(
                tool.input_schema.get("type"),
                Some(&serde_json::Value::String("object".to_owned()))
            );
        }
    }
}
