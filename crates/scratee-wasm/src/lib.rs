//! `scratee-wasm`: WebAssembly bindings for `scratee-core`, `scratee-pdf` and `scratee-log`,
//! so term extraction and deterministic remediation lookup run locally in the browser.
//!
//! JavaScript API (built with `wasm-bindgen --target web`):
//!
//! * `extract(text, topK?)` returns a `scratee_core::ExtractionResult` for
//!   Markdown or plain text.
//! * `extract_with_options(text, topK?, filterConfig?, includeFixes?)` runs
//!   extraction with a custom [`FilterConfig`] and optional deduplicated
//!   `remediations`.
//! * `extract_pdf(bytes, topK?)` returns a `scratee_pdf::PdfExtractionResult`
//!   for the bytes of a PDF (`Uint8Array`).
//! * `extract_log(text, topK?, focusFailures?)` returns a
//!   `scratee_log::LogExtractionResult` for CI/CD, build or platform log text,
//!   extracted with the embedded `logs` profile.
//! * `extract_log_with_options(text, topK?, focusFailures?, filterConfig?, includeFixes?)`
//!   runs log extraction with a custom [`FilterConfig`] and optional
//!   deduplicated `remediations`.
//! * `normalize_log(text, focusFailures?)` returns the normalized log text
//!   that the spans of `extract_log` index, for highlighting.
//! * `lookup_remediation(term, kind)` returns a deterministic
//!   [`RemediationHint`] (or `null`) for a term and [`TermKind`].
//! * `default_filter_config()` returns the default [`FilterConfig`] object.
//! * `term_kinds()` returns all [`TermKind`] names in matcher precedence order.
//! * `version()` returns the crate version, which is the `scratee-core` version.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use scratee_core::{
    ExtractionResult, Extractor, FilterConfig, RemediationHint, TermKind, collect_remediations,
};
use scratee_log::{LogExtractionResult, LogOptions};
use scratee_pdf::{PdfExtractionResult, PdfOptions};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
export type TermKind =
  | "cve_id"
  | "standard_id"
  | "error_code"
  | "infra_state"
  | "protocol"
  | "function_symbol"
  | "config_key"
  | "cli_flag"
  | "identifier"
  | "acronym"
  | "technical_phrase";

export interface FilterConfig {
  enabled: boolean;
  filter_temporal_and_metrics: boolean;
  filter_ephemeral_ids: boolean;
  filter_high_entropy: boolean;
  normalize_k8s_pod_suffixes: boolean;
  filter_boilerplate: boolean;
  include_network_addresses: boolean;
}

export interface RemediationHint {
  cause: string;
  fix: string;
  verify_cmd?: string;
}
"#;

/// Budget of decompressed PDF content, CMaps and text per call: 64 MiB.
///
/// Tighter than the `scratee-pdf` default (256 MiB) so a hostile PDF cannot
/// freeze or exhaust the browser tab. Matches `scratee-api`.
pub const MAX_PDF_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

// The browser budget must stay tighter than the library default.
const _: () = assert!(MAX_PDF_DECOMPRESSED_BYTES < scratee_pdf::DEFAULT_MAX_DECOMPRESSED_BYTES);

/// All `TermKind` variants in matcher precedence order.
pub const ALL_TERM_KINDS: [TermKind; 11] = [
    TermKind::CveId,
    TermKind::StandardId,
    TermKind::ErrorCode,
    TermKind::InfraState,
    TermKind::Protocol,
    TermKind::FunctionSymbol,
    TermKind::ConfigKey,
    TermKind::CliFlag,
    TermKind::Identifier,
    TermKind::Acronym,
    TermKind::TechnicalPhrase,
];

/// Extraction result paired with optional deduplicated remediations.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TextExtractionWithFixes {
    /// Core extraction result.
    #[serde(flatten)]
    pub result: ExtractionResult,
    /// Deduplicated remediation hints keyed by canonical term.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediations: Option<BTreeMap<String, RemediationHint>>,
}

/// Log extraction result paired with optional deduplicated remediations.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LogExtractionWithFixes {
    /// Log extraction result.
    #[serde(flatten)]
    pub result: LogExtractionResult,
    /// Deduplicated remediation hints keyed by canonical term.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediations: Option<BTreeMap<String, RemediationHint>>,
}

/// The default-tech extractor, built once per module instance.
fn extractor() -> Result<&'static Extractor, String> {
    static EXTRACTOR: OnceLock<Extractor> = OnceLock::new();
    if let Some(e) = EXTRACTOR.get() {
        return Ok(e);
    }
    let built = Extractor::default_tech().map_err(|e| e.to_string())?;
    Ok(EXTRACTOR.get_or_init(|| built))
}

/// The logs extractor, built once per module instance.
fn log_extractor() -> Result<&'static Extractor, String> {
    static LOG_EXTRACTOR: OnceLock<Extractor> = OnceLock::new();
    if let Some(e) = LOG_EXTRACTOR.get() {
        return Ok(e);
    }
    let built = Extractor::logs().map_err(|e| e.to_string())?;
    Ok(LOG_EXTRACTOR.get_or_init(|| built))
}

/// Log options from the JavaScript arguments.
fn log_options(top_k: Option<usize>, focus_failures: Option<bool>) -> LogOptions {
    LogOptions {
        focus_failures: focus_failures.unwrap_or(false),
        top_k,
    }
}

/// PDF options used by [`extract_pdf`].
#[must_use]
pub fn pdf_options() -> PdfOptions {
    PdfOptions {
        max_decompressed_bytes: MAX_PDF_DECOMPRESSED_BYTES,
        ..PdfOptions::default()
    }
}

/// Extracts terms from Markdown or plain text, keeping at most `top_k`.
///
/// # Errors
///
/// Only if the embedded profile fails to load, which `scratee-core`'s tests
/// rule out.
pub fn extract_text(text: &str, top_k: Option<usize>) -> Result<ExtractionResult, String> {
    let mut result = extractor()?.extract(text);
    if let Some(k) = top_k {
        result.terms.truncate(k);
        result.metadata_tags = scratee_core::scorer::metadata_tags(&result.terms);
    }
    Ok(result)
}

/// Extracts terms from Markdown or plain text with custom `filter_config` and
/// optional deduplicated `remediations`.
///
/// # Errors
///
/// Only if the embedded profile fails to load.
pub fn extract_text_with_options(
    text: &str,
    top_k: Option<usize>,
    filter_config: FilterConfig,
    include_fixes: bool,
) -> Result<TextExtractionWithFixes, String> {
    let mut result = extractor()?.extract_with_filter(text, &filter_config);
    if let Some(k) = top_k {
        result.terms.truncate(k);
        result.metadata_tags = scratee_core::scorer::metadata_tags(&result.terms);
    }
    let remediations = include_fixes.then(|| {
        collect_remediations(result.terms.iter().map(|t| (t.term.as_str(), t.kind)))
    });
    Ok(TextExtractionWithFixes {
        result,
        remediations,
    })
}

/// Extracts terms from the bytes of a PDF, keeping at most `top_k` per page
/// and in the summary.
///
/// # Errors
///
/// A message for invalid, corrupted, encrypted or oversized PDFs.
pub fn extract_pdf_document(
    bytes: &[u8],
    top_k: Option<usize>,
) -> Result<PdfExtractionResult, String> {
    scratee_pdf::extract_pdf_bytes_with_options(bytes, extractor()?, top_k, &pdf_options())
        .map_err(|e| e.to_string())
}

/// Extracts terms from log text with the `logs` profile, keeping at most
/// `top_k`; with `focus_failures`, only failure lines and their context.
///
/// # Errors
///
/// Only if the embedded profile fails to load.
pub fn extract_log_text(
    text: &str,
    top_k: Option<usize>,
    focus_failures: Option<bool>,
) -> Result<LogExtractionResult, String> {
    scratee_log::extract_log_str(log_extractor()?, text, log_options(top_k, focus_failures))
        .map_err(|e| e.to_string())
}

/// Extracts terms from log text with custom `filter_config` and optional
/// deduplicated `remediations`.
///
/// # Errors
///
/// Only if the embedded profile fails to load.
pub fn extract_log_text_with_options(
    text: &str,
    top_k: Option<usize>,
    focus_failures: Option<bool>,
    filter_config: FilterConfig,
    include_fixes: bool,
) -> Result<LogExtractionWithFixes, String> {
    let base = log_extractor()?;
    let configured = base.clone().with_filter_config(filter_config);
    let result =
        scratee_log::extract_log_str(&configured, text, log_options(top_k, focus_failures))
            .map_err(|e| e.to_string())?;
    let remediations = include_fixes.then(|| {
        collect_remediations(result.terms.iter().map(|t| (t.term.as_str(), t.kind)))
    });
    Ok(LogExtractionWithFixes {
        result,
        remediations,
    })
}

/// Looks up a deterministic remediation hint by `term` and `kind` name.
///
/// # Errors
///
/// Returns an error string if `kind` is not a recognized `TermKind`.
pub fn lookup_term_remediation(term: &str, kind: &str) -> Result<Option<RemediationHint>, String> {
    let parsed = parse_term_kind(kind).ok_or_else(|| format!("unknown TermKind: {kind:?}"))?;
    Ok(scratee_core::lookup_remediation(term, parsed))
}

/// Parses a `snake_case` `TermKind` string.
#[must_use]
pub fn parse_term_kind(kind: &str) -> Option<TermKind> {
    ALL_TERM_KINDS.into_iter().find(|k| k.as_str() == kind)
}

/// The normalized log text that the spans of [`extract_log_text`] index.
#[must_use]
pub fn normalized_log_text(text: &str, focus_failures: Option<bool>) -> String {
    scratee_log::normalize_log_with(text, &log_options(None, focus_failures)).text
}

/// `extract(text, topK?)`: terms from Markdown or plain text.
///
/// # Errors
///
/// Throws if extraction or serialization fails.
#[wasm_bindgen]
pub fn extract(text: &str, top_k: Option<usize>) -> Result<JsValue, JsError> {
    let result = extract_text(text, top_k).map_err(|e| JsError::new(&e))?;
    to_js(&result)
}

/// `extract_with_options(text, topK?, filterConfig?, includeFixes?)`:
/// terms from Markdown or plain text with custom `FilterConfig` and optional
/// deduplicated `remediations`.
///
/// # Errors
///
/// Throws if `filterConfig` is malformed or extraction/serialization fails.
#[wasm_bindgen]
pub fn extract_with_options(
    text: &str,
    top_k: Option<usize>,
    filter_config: JsValue,
    include_fixes: Option<bool>,
) -> Result<JsValue, JsError> {
    let cfg = parse_filter_config(filter_config)?;
    let result = extract_text_with_options(text, top_k, cfg, include_fixes.unwrap_or(false))
        .map_err(|e| JsError::new(&e))?;
    to_js(&result)
}

/// `extract_pdf(bytes, topK?)`: per-page terms and a document summary.
///
/// # Errors
///
/// Throws for invalid, corrupted, encrypted or oversized PDFs.
#[wasm_bindgen]
pub fn extract_pdf(bytes: &[u8], top_k: Option<usize>) -> Result<JsValue, JsError> {
    let result = extract_pdf_document(bytes, top_k).map_err(|e| JsError::new(&e))?;
    to_js(&result)
}

/// `extract_log(text, topK?, focusFailures?)`: terms from CI/CD, build or
/// platform log text. Spans index the text `normalize_log` returns.
///
/// # Errors
///
/// Throws if extraction or serialization fails.
#[wasm_bindgen]
pub fn extract_log(
    text: &str,
    top_k: Option<usize>,
    focus_failures: Option<bool>,
) -> Result<JsValue, JsError> {
    let result = extract_log_text(text, top_k, focus_failures).map_err(|e| JsError::new(&e))?;
    to_js(&result)
}

/// `extract_log_with_options(text, topK?, focusFailures?, filterConfig?, includeFixes?)`:
/// log extraction with custom `FilterConfig` and optional deduplicated
/// `remediations` (default `true`).
///
/// # Errors
///
/// Throws if `filterConfig` is malformed or extraction/serialization fails.
#[wasm_bindgen]
pub fn extract_log_with_options(
    text: &str,
    top_k: Option<usize>,
    focus_failures: Option<bool>,
    filter_config: JsValue,
    include_fixes: Option<bool>,
) -> Result<JsValue, JsError> {
    let cfg = parse_filter_config(filter_config)?;
    let result = extract_log_text_with_options(
        text,
        top_k,
        focus_failures,
        cfg,
        include_fixes.unwrap_or(true),
    )
    .map_err(|e| JsError::new(&e))?;
    to_js(&result)
}

/// `lookup_remediation(term, kind)`: deterministic remediation hint or `null`.
///
/// # Errors
///
/// Throws if `kind` is not a valid `TermKind` name.
#[wasm_bindgen]
pub fn lookup_remediation(term: &str, kind: &str) -> Result<JsValue, JsError> {
    let hint = lookup_term_remediation(term, kind).map_err(|e| JsError::new(&e))?;
    to_js(&hint)
}

/// `default_filter_config()`: the default `FilterConfig` object.
///
/// # Errors
///
/// Throws if serialization fails.
#[wasm_bindgen]
pub fn default_filter_config() -> Result<JsValue, JsError> {
    to_js(&FilterConfig::default())
}

/// `term_kinds()`: every `TermKind` name in matcher precedence order.
///
/// # Errors
///
/// Throws if serialization fails.
#[wasm_bindgen]
pub fn term_kinds() -> Result<JsValue, JsError> {
    let kinds: Vec<&'static str> = ALL_TERM_KINDS.iter().map(|k| k.as_str()).collect();
    to_js(&kinds)
}

/// `normalize_log(text, focusFailures?)`: the normalized log text that the
/// spans of `extract_log` index.
#[wasm_bindgen]
#[must_use]
pub fn normalize_log(text: &str, focus_failures: Option<bool>) -> String {
    normalized_log_text(text, focus_failures)
}

/// `version()`: the crate version (the workspace version, which is also the
/// `scratee-core` version).
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn parse_filter_config(value: JsValue) -> Result<FilterConfig, JsError> {
    if value.is_undefined() || value.is_null() {
        return Ok(FilterConfig::default());
    }
    serde_wasm_bindgen::from_value(value)
        .map_err(|e| JsError::new(&format!("invalid FilterConfig: {e}")))
}

/// Serializes `value` as a plain JSON-compatible JavaScript object.
fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsError> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| JsError::new(&format!("cannot serialize result: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdf(result: scratee_pdf::fixtures::FixtureResult) -> Vec<u8> {
        match result {
            Ok(bytes) => bytes,
            Err(e) => panic!("fixture build failed: {e}"),
        }
    }

    #[test]
    fn text_matches_core_and_applies_top_k() {
        let text = "Retry on `ECONNREFUSED` via `retryWithBackoff()` and RAG.";
        let full = extract_text(text, None).unwrap_or_else(|e| panic!("{e}"));
        let core = Extractor::default_tech()
            .map(|e| e.extract(text))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(full, core);
        assert!(full.terms.len() > 1);

        let top = extract_text(text, Some(1)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(top.terms, full.terms[..1]);
        assert_eq!(top.metadata_tags, vec![full.terms[0].normalized.clone()]);
    }

    #[test]
    fn empty_and_whitespace_input_give_no_terms() {
        for input in ["", "   \n\t  ", "the and of"] {
            let result = extract_text(input, None).unwrap_or_else(|e| panic!("{e}"));
            assert!(result.terms.is_empty(), "{input:?}");
            assert!(result.metadata_tags.is_empty(), "{input:?}");
            assert_eq!(result.input_bytes, input.len());
        }
        let top = extract_text("", Some(5)).unwrap_or_else(|e| panic!("{e}"));
        assert!(top.terms.is_empty());
    }

    #[test]
    fn valid_technical_terms_are_typed() {
        let text = "Patch CVE-2026-18421: ERR_CONNECTION_RESET in `parseFlow()`, state_root, RAG.";
        let result = extract_text(text, None).unwrap_or_else(|e| panic!("{e}"));
        let kinds: Vec<(&str, scratee_core::TermKind)> = result
            .terms
            .iter()
            .map(|t| (t.term.as_str(), t.kind))
            .collect();
        for expected in [
            ("CVE-2026-18421", scratee_core::TermKind::CveId),
            ("ERR_CONNECTION_RESET", scratee_core::TermKind::ErrorCode),
            ("parseFlow()", scratee_core::TermKind::FunctionSymbol),
            ("state_root", scratee_core::TermKind::Identifier),
            ("RAG", scratee_core::TermKind::Acronym),
        ] {
            assert!(
                kinds.contains(&expected),
                "{expected:?} missing in {kinds:?}"
            );
        }
    }

    #[test]
    fn top_k_zero_and_oversized_values() {
        let text = "RAG BM25 TLS E0382";
        let all = extract_text(text, None).unwrap_or_else(|e| panic!("{e}"));
        let none = extract_text(text, Some(0)).unwrap_or_else(|e| panic!("{e}"));
        assert!(none.terms.is_empty() && none.metadata_tags.is_empty());
        let big = extract_text(text, Some(1_000)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(big, all);
    }

    #[test]
    fn utf8_spans_index_the_original_text() {
        let text = "café → state_root, résumé — CVE-2026-18421 🚀 then `parseFlow()`";
        let result = extract_text(text, None).unwrap_or_else(|e| panic!("{e}"));
        assert!(result.terms.len() >= 3);
        for term in &result.terms {
            for span in &term.spans {
                let slice = text.get(span.start..span.end);
                assert_eq!(
                    slice.map(str::to_ascii_lowercase).as_deref(),
                    Some(term.normalized.as_str()),
                    "{term:?}"
                );
            }
        }
    }

    #[test]
    fn version_matches_core() {
        assert_eq!(version(), scratee_core::ENGINE_VERSION);
        assert!(!version().is_empty());
    }

    #[test]
    fn pdf_extracts_pages_and_summary() {
        let bytes = pdf(scratee_pdf::fixtures::unicode_text_pdf(&[
            "café → CVE-2026-\n18421 and RAG",
            "ERR_CONNECTION_RESET",
        ]));
        let result = extract_pdf_document(&bytes, Some(5)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(result.summary.total_pages, 2);
        assert!(!result.summary.is_likely_scanned);
        let cve = result
            .summary
            .terms
            .iter()
            .find(|t| t.term == "CVE-2026-18421");
        assert_eq!(cve.map(|t| t.pages.clone()), Some(vec![1]));
        assert!(result.pages.iter().all(|p| p.terms.len() <= 5));
    }

    #[test]
    fn pdf_errors_are_clean_messages() {
        let cases = [
            (Vec::new(), "invalid PDF: missing %PDF- header"),
            (
                b"# just markdown".to_vec(),
                "invalid PDF: missing %PDF- header",
            ),
            (
                pdf(scratee_pdf::fixtures::encrypted_pdf(&["RAG"], "secret")),
                "PDF is password-protected",
            ),
        ];
        for (bytes, expected) in cases {
            assert_eq!(
                extract_pdf_document(&bytes, None).err().as_deref(),
                Some(expected)
            );
        }
        let valid = pdf(scratee_pdf::fixtures::text_pdf(&["RAG and BM25"]));
        let truncated = &valid[..valid.len() / 2];
        let err = extract_pdf_document(truncated, None)
            .err()
            .unwrap_or_default();
        assert!(err.starts_with("invalid PDF: "), "{err}");
    }

    #[test]
    fn scanned_pdf_is_flagged_not_an_error() {
        let bytes = pdf(scratee_pdf::fixtures::image_only_pdf(1));
        let result = extract_pdf_document(&bytes, None).unwrap_or_else(|e| panic!("{e}"));
        assert!(result.summary.is_likely_scanned);
        assert!(result.summary.terms.is_empty());
    }

    #[test]
    fn log_matches_scratee_log_and_spans_index_normalized_text() {
        let text = "2026-12-13T17:52:01Z \u{1b}[31mERROR\u{1b}[0m → ✖ ERR_CONNECTION_RESET\n\
                    {\"level\":\"error\",\"message\":\"pod OOMKilled\",\"trace_id\":\"t_1\"}\n\
                    INFO GET /health 200 OK\n";
        let result = extract_log_text(text, None, None).unwrap_or_else(|e| panic!("{e}"));
        let direct = Extractor::logs()
            .map_err(|e| e.to_string())
            .and_then(|e| {
                scratee_log::extract_log_str(&e, text, LogOptions::default())
                    .map_err(|e| e.to_string())
            })
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(result, direct);
        assert_eq!(result.profile, "logs");
        let names: Vec<&str> = result.terms.iter().map(|t| t.term.as_str()).collect();
        assert_eq!(names, vec!["ERR_CONNECTION_RESET", "OOMKilled"]);

        let normalized = normalized_log_text(text, None);
        assert_eq!(normalized.len(), result.normalized_bytes);
        for t in &result.terms {
            for s in &t.spans {
                assert_eq!(normalized.get(s.start..s.end), Some(t.term.as_str()));
            }
        }
    }

    #[test]
    fn log_top_k_and_focus_failures() {
        let mut text = String::new();
        for i in 1..=30 {
            text.push_str(&format!("INFO tick RAG_{i}\n"));
        }
        text.push_str("panic: SIGSEGV in worker\n");
        let focused =
            extract_log_text(&text, Some(1), Some(true)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((focused.total_lines, focused.processed_lines), (31, 4));
        assert_eq!(focused.terms.len(), 1);
        assert_eq!(focused.terms[0].term, "SIGSEGV");
        let normalized = normalized_log_text(&text, Some(true));
        assert_eq!(
            normalized,
            "INFO tick RAG_28\nINFO tick RAG_29\nINFO tick RAG_30\npanic: SIGSEGV in worker"
        );
        let all = extract_log_text(&text, None, Some(false)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(all.processed_lines, 31);
        assert_eq!(
            extract_log_text("", None, None).map(|r| r.terms.len()),
            Ok(0)
        );
    }

    #[test]
    fn options_and_remediation_bindings_work() {
        let with_fixes = extract_log_text_with_options(
            "ERROR OOMKilled\nERROR OOMKilled\nERROR ECONNRESET\n",
            None,
            None,
            FilterConfig::default(),
            true,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let rem = with_fixes.remediations.as_ref();
        assert!(rem.is_some_and(|m| m.contains_key("OOMKilled") && m.contains_key("ECONNRESET")));

        let raw = extract_text_with_options("GET /healthz", None, FilterConfig::disabled(), false)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(raw.remediations.is_none());
        assert!(raw.result.terms.iter().any(|t| t.term == "GET"));

        let hint = lookup_term_remediation("OOMKilled", "infra_state")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(hint.is_some());
        assert!(lookup_term_remediation("OOMKilled", "bogus_kind").is_err());
        assert_eq!(ALL_TERM_KINDS.len(), 11);
    }

    #[test]
    fn pdf_options_use_the_browser_budget() {
        let options = pdf_options();
        assert_eq!(options.max_decompressed_bytes, MAX_PDF_DECOMPRESSED_BYTES);
        assert_eq!(options.max_pages, scratee_pdf::DEFAULT_MAX_PAGES);
    }
}
