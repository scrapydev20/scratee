//! Serialized views of extraction results with each term's `spans` (and
//! `lines`) capped.
//!
//! Agents rarely need every byte offset of a term that occurs hundreds of
//! times, and full span lists can dominate a tool response. By default each
//! term keeps its first [`DEFAULT_MAX_SPANS`] spans; `count` stays exact and
//! a capped term carries `"spans_truncated": true`. The field is omitted
//! otherwise, so with no cap (`all_spans`) the JSON is byte-identical to
//! serializing the `scratee-core`, `scratee-log` or `scratee-pdf` result
//! directly. The capping lives here, never in `scratee-core`.

use std::collections::BTreeMap;
use std::ops::Not;

use scratee_core::{
    ExtractedTerm, ExtractionResult, RemediationHint, Span, TermKind, collect_remediations,
};
use scratee_log::{LogExtractionResult, LogFormat, LogTerm};
use scratee_pdf::{PdfDocumentSummary, PdfExtractionResult, PdfPageResult};
use serde::Serialize;

/// Default cap on serialized `spans` and `lines` per term.
pub const DEFAULT_MAX_SPANS: usize = 5;

/// One term, as `ExtractedTerm` or `LogTerm` serialize it, with capped
/// `spans` and `lines`.
#[derive(Debug, Serialize)]
struct TermView<'a> {
    term: &'a str,
    normalized: &'a str,
    kind: TermKind,
    score: f64,
    signal_score: f64,
    count: usize,
    spans: &'a [Span],
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_spans: Option<&'a [Span]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lines: Option<&'a [usize]>,
    #[serde(skip_serializing_if = "Not::not")]
    spans_truncated: bool,
}

/// The first `cap` entries of `items`, and whether any were dropped.
fn capped<T>(items: &[T], cap: Option<usize>) -> (&[T], bool) {
    match cap {
        Some(cap) if items.len() > cap => (items.get(..cap).unwrap_or(items), true),
        _ => (items, false),
    }
}

impl<'a> TermView<'a> {
    fn core(t: &'a ExtractedTerm, cap: Option<usize>) -> Self {
        let (spans, spans_truncated) = capped(&t.spans, cap);
        Self {
            term: &t.term,
            normalized: &t.normalized,
            kind: t.kind,
            score: t.score,
            signal_score: t.signal_score,
            count: t.count,
            spans,
            raw_spans: None,
            lines: None,
            spans_truncated,
        }
    }

    fn log(t: &'a LogTerm, cap: Option<usize>) -> Self {
        let (spans, spans_cut) = capped(&t.spans, cap);
        let (raw_spans_slice, raw_cut) = capped(&t.raw_spans, cap);
        let (lines, lines_cut) = capped(&t.lines, cap);
        Self {
            term: &t.term,
            normalized: &t.normalized,
            kind: t.kind,
            score: t.score,
            signal_score: t.signal_score,
            count: t.count,
            spans,
            raw_spans: (!raw_spans_slice.is_empty()).then_some(raw_spans_slice),
            lines: Some(lines),
            spans_truncated: spans_cut || raw_cut || lines_cut,
        }
    }
}

/// `scratee_core::ExtractionResult` with capped spans and optional
/// deduplicated remediation hints.
#[derive(Debug, Serialize)]
pub struct CoreView<'a> {
    engine_version: &'a str,
    profile: &'a str,
    input_bytes: usize,
    terms: Vec<TermView<'a>>,
    metadata_tags: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    remediations: Option<BTreeMap<String, RemediationHint>>,
}

impl<'a> CoreView<'a> {
    /// Caps each term's spans at `cap` (`None` keeps them all).
    #[must_use]
    pub fn new(r: &'a ExtractionResult, cap: Option<usize>) -> Self {
        Self::with_fixes(r, cap, false)
    }

    /// Caps spans at `cap` and, when `include_fixes` is `true`, attaches a
    /// deduplicated `remediations` map keyed by canonical term.
    #[must_use]
    pub fn with_fixes(r: &'a ExtractionResult, cap: Option<usize>, include_fixes: bool) -> Self {
        let remediations = include_fixes.then(|| {
            collect_remediations(r.terms.iter().map(|t| (t.term.as_str(), t.kind)))
        });
        Self {
            engine_version: &r.engine_version,
            profile: &r.profile,
            input_bytes: r.input_bytes,
            terms: r.terms.iter().map(|t| TermView::core(t, cap)).collect(),
            metadata_tags: &r.metadata_tags,
            remediations,
        }
    }
}

/// `scratee_log::LogExtractionResult` with capped spans and lines and optional
/// deduplicated remediation hints.
#[derive(Debug, Serialize)]
pub struct LogView<'a> {
    engine_version: &'a str,
    profile: &'a str,
    detected_format: LogFormat,
    total_lines: usize,
    processed_lines: usize,
    json_lines_detected: usize,
    ansi_stripped: bool,
    input_bytes: usize,
    normalized_bytes: usize,
    terms: Vec<TermView<'a>>,
    metadata_tags: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    remediations: Option<BTreeMap<String, RemediationHint>>,
}

impl<'a> LogView<'a> {
    /// Caps each term's spans and lines at `cap` (`None` keeps them all).
    #[must_use]
    pub fn new(r: &'a LogExtractionResult, cap: Option<usize>) -> Self {
        Self::with_fixes(r, cap, false)
    }

    /// Caps spans/lines at `cap` and, when `include_fixes` is `true`, attaches
    /// a deduplicated `remediations` map keyed by canonical term.
    #[must_use]
    pub fn with_fixes(
        r: &'a LogExtractionResult,
        cap: Option<usize>,
        include_fixes: bool,
    ) -> Self {
        let remediations = include_fixes.then(|| {
            collect_remediations(r.terms.iter().map(|t| (t.term.as_str(), t.kind)))
        });
        Self {
            engine_version: &r.engine_version,
            profile: &r.profile,
            detected_format: r.detected_format,
            total_lines: r.total_lines,
            processed_lines: r.processed_lines,
            json_lines_detected: r.json_lines_detected,
            ansi_stripped: r.ansi_stripped,
            input_bytes: r.input_bytes,
            normalized_bytes: r.normalized_bytes,
            terms: r.terms.iter().map(|t| TermView::log(t, cap)).collect(),
            metadata_tags: &r.metadata_tags,
            remediations,
        }
    }
}

/// `scratee_pdf::PdfPageResult` with capped spans.
#[derive(Debug, Serialize)]
struct PageView<'a> {
    page_number: u32,
    input_bytes: usize,
    terms: Vec<TermView<'a>>,
    metadata_tags: &'a [String],
}

impl<'a> PageView<'a> {
    fn new(p: &'a PdfPageResult, cap: Option<usize>) -> Self {
        Self {
            page_number: p.page_number,
            input_bytes: p.input_bytes,
            terms: p.terms.iter().map(|t| TermView::core(t, cap)).collect(),
            metadata_tags: &p.metadata_tags,
        }
    }
}

/// `scratee_pdf::PdfExtractionResult` with capped page spans. Summary terms
/// list `pages`, not spans, and are kept whole.
#[derive(Debug, Serialize)]
pub struct PdfView<'a> {
    engine_version: &'a str,
    profile: &'a str,
    pages: Vec<PageView<'a>>,
    summary: &'a PdfDocumentSummary,
}

impl<'a> PdfView<'a> {
    /// Caps each page term's spans at `cap` (`None` keeps them all).
    #[must_use]
    pub fn new(r: &'a PdfExtractionResult, cap: Option<usize>) -> Self {
        Self {
            engine_version: &r.engine_version,
            profile: &r.profile,
            pages: r.pages.iter().map(|p| PageView::new(p, cap)).collect(),
            summary: &r.summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scratee_core::Extractor;
    use scratee_log::LogOptions;

    fn json<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap_or_default()
    }

    fn input() -> String {
        format!("é {}", "RAG TLS ".repeat(7)) + "ECONNREFUSED"
    }

    #[test]
    fn uncapped_views_serialize_exactly_like_the_results() {
        let Ok(e) = Extractor::default_tech() else {
            panic!("profile")
        };
        let core = e.extract(&input());
        assert_eq!(json(&CoreView::new(&core, None)), json(&core));

        let Ok(logs) = Extractor::logs() else {
            panic!("profile")
        };
        let log = scratee_log::extract_log_str(&logs, &input(), LogOptions::default());
        let Ok(log) = log else { panic!("log") };
        assert_eq!(json(&LogView::new(&log, None)), json(&log));

        let pages = vec![input(), "TLS".to_owned()];
        let Ok(pdf) = scratee_pdf::extract_page_texts(&pages, &e, None) else {
            panic!("pdf")
        };
        assert_eq!(json(&PdfView::new(&pdf, None)), json(&pdf));
    }

    #[test]
    fn capped_views_keep_count_and_flag_truncation() {
        let Ok(e) = Extractor::default_tech() else {
            panic!("profile")
        };
        let core = e.extract(&input());
        let v: serde_json::Value =
            serde_json::from_str(&json(&CoreView::new(&core, Some(DEFAULT_MAX_SPANS))))
                .unwrap_or_default();
        let rag = v["terms"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["term"] == "RAG").cloned())
            .unwrap_or_default();
        assert_eq!(rag["count"], 7);
        assert_eq!(rag["spans"].as_array().map(Vec::len), Some(5));
        assert_eq!(rag["spans_truncated"], true);
        assert_eq!(rag["spans"][0]["start"], "é ".len());
        let econn = v["terms"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["term"] == "ECONNREFUSED").cloned())
            .unwrap_or_default();
        assert!(econn.get("spans_truncated").is_none(), "{econn}");
        assert!(econn.get("lines").is_none(), "{econn}");
    }

    #[test]
    fn log_lines_are_capped_too() {
        let Ok(logs) = Extractor::logs() else {
            panic!("profile")
        };
        let text: String = (0..8)
            .map(|i| format!("job {i} failed: ETIMEDOUT\n"))
            .collect();
        let Ok(log) = scratee_log::extract_log_str(&logs, &text, LogOptions::default()) else {
            panic!("log")
        };
        let v: serde_json::Value =
            serde_json::from_str(&json(&LogView::new(&log, Some(3)))).unwrap_or_default();
        let t = &v["terms"][0];
        assert_eq!(t["term"], "ETIMEDOUT");
        assert_eq!(t["count"], 8);
        assert_eq!(t["lines"], serde_json::json!([1, 2, 3]));
        assert_eq!(t["spans"].as_array().map(Vec::len), Some(3));
        assert_eq!(t["spans_truncated"], true);
    }
}
