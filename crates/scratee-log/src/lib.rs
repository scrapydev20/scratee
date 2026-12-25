//! `scratee-log`: technical term extraction from CI/CD, build and platform logs
//! (Jenkins, GitHub Actions, Vercel, Cloudflare, Splunk, Kubernetes, …).
//!
//! Raw log text is first normalized (see [`normalize`]): ANSI escapes,
//! control characters, timestamps, UUIDs, URLs and hex IDs are removed, and
//! NDJSON lines are reduced to their message, error and stack payloads. The
//! normalized text then goes through a `scratee-core` [`Extractor`], normally
//! one built from the embedded `logs` profile ([`logs_extractor`]).
//! `scratee-core` itself stays free of log-specific code.
//!
//! # Ranking
//!
//! `scratee-core` scores terms by kind, frequency and context. Log triage
//! needs the rare root cause, not the line that repeats a thousand times,
//! so [`extract_normalized`] then rescales each score (in the core's raw
//! score space, so scores stay in `[0, 1]`):
//!
//! * `error_code` and `cve_id` terms: × [`ERROR_KIND_BOOST`];
//! * terms on a failure line ([`NormalizedLog::failure_lines`]):
//!   × [`FAILURE_LINE_BOOST`]; `identifier` terms found only on other lines
//!   (context): × [`CONTEXT_IDENTIFIER_PENALTY`]. Both apply only when the
//!   log has a failure line;
//! * with at least [`UBIQUITY_MIN_LINES`] processed lines, `identifier`
//!   terms on more than 80% of them (component names, per-line constants):
//!   × [`UBIQUITOUS_IDENTIFIER_PENALTY`].
//!
//! So a single `ERR_DATA_INSERT` or `ClassCastException` on a failure line
//! outranks routine identifiers such as `TIME_TICK` or `oldVal` that only
//! repeat around it. Terms are then re-sorted (score desc, term asc, kind
//! asc) before `top_k` applies.
//!
//! # Offsets
//!
//! Every `Span` in [`LogExtractionResult::terms`] is a UTF-8 byte range into
//! the **normalized** text, which [`normalize_log_with`] returns. Each term
//! also lists the 1-indexed input `lines` it appears on.
//!
//! ```
//! # fn main() -> Result<(), scratee_log::ScrateeLogError> {
//! use scratee_log::{LogOptions, extract_log_str, logs_extractor, normalize_log_with};
//!
//! let input = "2026-12-13T17:52:01Z \u{1b}[31mERROR\u{1b}[0m upstream ERR_CONNECTION_RESET\n";
//! let extractor = logs_extractor()?;
//! let options = LogOptions::default();
//! let result = extract_log_str(&extractor, input, options)?;
//! let normalized = normalize_log_with(input, &options);
//!
//! let term = &result.terms[0];
//! assert_eq!(term.term, "ERR_CONNECTION_RESET");
//! assert_eq!(&normalized.text[term.spans[0].start..term.spans[0].end], "ERR_CONNECTION_RESET");
//! assert_eq!(term.lines, vec![1]);
//! assert!(result.ansi_stripped);
//! # Ok(())
//! # }
//! ```
//!
//! # Guarantees
//!
//! * Deterministic: the same input, extractor and options always give the
//!   same result.
//! * No panics on any input, including invalid UTF-8 via
//!   [`extract_log_bytes`] (decoded lossily).
//! * No logging. Error messages never contain log text or file paths.
//! * Compiles for `wasm32-unknown-unknown`; only [`extract_log_file`] is
//!   compiled out there.

pub mod error;
pub mod normalize;

use std::collections::BTreeSet;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use scratee_core::{ExtractedTerm, Extractor, Span, TermKind};
use serde::{Deserialize, Serialize};

pub use error::{Result, ScrateeLogError};
pub use normalize::{
    LogFormat, LogOptions, NormalizedLog, detect_log_format, normalize_log, normalize_log_with,
    strip_ansi_with_map,
};

/// One extracted term, with the input lines it appears on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogTerm {
    /// Canonical display form.
    pub term: String,
    /// Lowercase normalized tag.
    pub normalized: String,
    /// Kind assigned by the matchers.
    pub kind: TermKind,
    /// Score in `[0.0, 1.0]`.
    pub score: f64,
    /// Deterministic intrinsic signal specificity score in `[0.0, 1.0]`.
    #[serde(default)]
    pub signal_score: f64,
    /// Number of occurrences.
    pub count: usize,
    /// Occurrence spans into the normalized text, ascending.
    pub spans: Vec<Span>,
    /// Occurrence spans mapped back to exact UTF-8 byte offsets in the raw
    /// input (for occurrences on raw/ANSI-stripped lines; omitted for parsed
    /// JSON/logfmt fields).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_spans: Vec<Span>,
    /// 1-indexed input lines with an occurrence, ascending and deduplicated.
    pub lines: Vec<usize>,
}

/// Result of extracting terms from one log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogExtractionResult {
    /// `scratee-core` version that produced this result.
    pub engine_version: String,
    /// Name of the profile used (normally `"logs"`).
    pub profile: String,
    /// Auto-detected dominant log format.
    #[serde(default)]
    pub detected_format: LogFormat,
    /// Number of lines in the input.
    pub total_lines: usize,
    /// Number of input lines extracted from: all of them, or the failure
    /// windows with [`LogOptions::focus_failures`].
    pub processed_lines: usize,
    /// Number of input lines parsed as JSON objects.
    pub json_lines_detected: usize,
    /// Whether ANSI escape sequences were removed.
    pub ansi_stripped: bool,
    /// Length of the input in bytes.
    pub input_bytes: usize,
    /// Length of the normalized text in bytes.
    pub normalized_bytes: usize,
    /// Terms ranked by score desc, then term asc, then kind asc.
    pub terms: Vec<LogTerm>,
    /// Deduplicated normalized tags of `terms`, in rank order.
    pub metadata_tags: Vec<String>,
}

/// Score factor for `error_code` and `cve_id` terms.
pub const ERROR_KIND_BOOST: f64 = 2.0;

/// Score factor for terms with an occurrence on a failure line.
pub const FAILURE_LINE_BOOST: f64 = 1.5;

/// Score factor for `identifier` terms found only on non-failure lines of
/// a log that has failure lines.
pub const CONTEXT_IDENTIFIER_PENALTY: f64 = 0.6;

/// Score factor for `identifier` terms on more than 80% of the processed
/// lines, once there are at least [`UBIQUITY_MIN_LINES`] of them.
pub const UBIQUITOUS_IDENTIFIER_PENALTY: f64 = 0.05;

/// Minimum processed lines before [`UBIQUITOUS_IDENTIFIER_PENALTY`] applies.
pub const UBIQUITY_MIN_LINES: usize = 20;

/// Builds an [`Extractor`] for the embedded `logs` profile.
///
/// # Errors
///
/// [`ScrateeLogError::Extractor`] only if the embedded profile is invalid,
/// which `scratee-core`'s tests rule out.
pub fn logs_extractor() -> Result<Extractor> {
    Ok(Extractor::logs()?)
}

/// Normalizes and extracts terms from log text.
///
/// # Errors
///
/// None today: the `Result` keeps the signature stable for future limits.
pub fn extract_log_str(
    extractor: &Extractor,
    input: &str,
    options: LogOptions,
) -> Result<LogExtractionResult> {
    let normalized = normalize_log_with(input, &options);
    Ok(extract_normalized(extractor, &normalized, options.top_k))
}

/// [`extract_log_str`] for raw bytes, decoded as UTF-8 with invalid
/// sequences replaced by `U+FFFD`. `input_bytes` is `bytes.len()`.
///
/// # Errors
///
/// See [`extract_log_str`].
pub fn extract_log_bytes(
    extractor: &Extractor,
    bytes: &[u8],
    options: LogOptions,
) -> Result<LogExtractionResult> {
    let text = String::from_utf8_lossy(bytes);
    let mut result = extract_log_str(extractor, &text, options)?;
    result.input_bytes = bytes.len();
    Ok(result)
}

/// Reads a log file and extracts terms; see [`extract_log_bytes`].
///
/// Not available on `wasm32` targets, which have no file system: read the
/// bytes in the host and call [`extract_log_bytes`].
///
/// # Errors
///
/// [`ScrateeLogError::Io`] if the file cannot be read.
#[cfg(not(target_arch = "wasm32"))]
pub fn extract_log_file(
    extractor: &Extractor,
    path: &Path,
    options: LogOptions,
) -> Result<LogExtractionResult> {
    let bytes = std::fs::read(path)?;
    extract_log_bytes(extractor, &bytes, options)
}

/// Extracts terms from an already normalized log, ranks them for triage
/// (see [Ranking](crate#ranking)), and keeps at most `top_k`.
#[must_use]
pub fn extract_normalized(
    extractor: &Extractor,
    log: &NormalizedLog,
    top_k: Option<usize>,
) -> LogExtractionResult {
    let core = extractor.extract(&log.text);
    let mut terms: Vec<LogTerm> = core
        .terms
        .into_iter()
        .map(|term| with_lines(term, log))
        .collect();
    rerank(&mut terms, log, extractor.profile().scoring.saturation_k);
    if let Some(k) = top_k {
        terms.truncate(k);
    }
    let mut seen = BTreeSet::new();
    let metadata_tags = terms
        .iter()
        .filter(|t| seen.insert(t.normalized.as_str()))
        .map(|t| t.normalized.clone())
        .collect();

    LogExtractionResult {
        engine_version: core.engine_version,
        profile: core.profile,
        detected_format: log.detected_format,
        total_lines: log.total_lines,
        processed_lines: log.processed_lines,
        json_lines_detected: log.json_lines_detected,
        ansi_stripped: log.ansi_stripped,
        input_bytes: log.input_bytes,
        normalized_bytes: log.text.len(),
        terms,
        metadata_tags,
    }
}

/// Applies the log ranking factors to every term, then sorts by score
/// desc (`total_cmp`), term asc, kind asc.
fn rerank(terms: &mut [LogTerm], log: &NormalizedLog, saturation_k: f64) {
    let has_failures = !log.failure_lines.is_empty();
    let ubiquity_applies = log.processed_lines >= UBIQUITY_MIN_LINES;
    for term in terms.iter_mut() {
        let on_failure_line = term
            .lines
            .iter()
            .any(|line| log.failure_lines.binary_search(line).is_ok());
        let identifier = term.kind == TermKind::Identifier;
        let mut factor = 1.0;
        if matches!(
            term.kind,
            TermKind::ErrorCode | TermKind::CveId | TermKind::InfraState
        ) {
            factor *= ERROR_KIND_BOOST;
        }
        if has_failures {
            if on_failure_line {
                factor *= FAILURE_LINE_BOOST;
            } else if identifier {
                factor *= CONTEXT_IDENTIFIER_PENALTY;
            }
        }
        // More than 80% of the processed lines.
        if identifier && ubiquity_applies && term.lines.len() * 5 > log.processed_lines * 4 {
            factor *= UBIQUITOUS_IDENTIFIER_PENALTY;
        }
        term.score = rescale(term.score, factor, saturation_k);
    }
    terms.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.term.cmp(&b.term))
            .then_with(|| a.kind.cmp(&b.kind))
    });
}

/// Multiplies the raw score behind `score = raw / (raw + k)` by `factor`
/// and normalizes it again with `scratee-core`'s scorer.
fn rescale(score: f64, factor: f64, saturation_k: f64) -> f64 {
    #[allow(clippy::float_cmp)] // Exactly 1.0 means "no factor applied".
    let unchanged = factor == 1.0;
    if unchanged || !(score > 0.0 && score < 1.0) {
        return score;
    }
    let raw = saturation_k * score / (1.0 - score);
    scratee_core::scorer::normalize(raw * factor, saturation_k)
}

fn with_lines(term: ExtractedTerm, log: &NormalizedLog) -> LogTerm {
    let lines: BTreeSet<usize> = term
        .spans
        .iter()
        .filter_map(|span| log.source_line(span.start))
        .collect();
    let raw_spans: Vec<Span> = term
        .spans
        .iter()
        .filter_map(|&span| log.map_to_raw_span(span))
        .collect();
    LogTerm {
        term: term.term,
        normalized: term.normalized,
        kind: term.kind,
        score: term.score,
        signal_score: term.signal_score,
        count: term.count,
        spans: term.spans,
        raw_spans,
        lines: lines.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extractor() -> Extractor {
        match logs_extractor() {
            Ok(e) => e,
            Err(e) => panic!("{e}"),
        }
    }

    fn run(input: &str, options: LogOptions) -> LogExtractionResult {
        match extract_log_str(&extractor(), input, options) {
            Ok(r) => r,
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn empty_input() {
        let r = run("", LogOptions::default());
        assert_eq!(r.profile, "logs");
        assert_eq!(r.engine_version, scratee_core::ENGINE_VERSION);
        assert_eq!((r.total_lines, r.processed_lines, r.input_bytes), (0, 0, 0));
        assert!(r.terms.is_empty() && r.metadata_tags.is_empty());
        assert!(!r.ansi_stripped);
    }

    #[test]
    fn top_k_truncates_terms_and_tags() {
        let input = "ECONNREFUSED SIGKILL TS2322 CVE-2026-18421 state_root";
        let full = run(input, LogOptions::default());
        assert_eq!(full.terms.len(), 5);
        let top = run(
            input,
            LogOptions {
                top_k: Some(2),
                ..LogOptions::default()
            },
        );
        assert_eq!(top.terms, full.terms[..2]);
        assert_eq!(top.metadata_tags, full.metadata_tags[..2]);
    }

    #[test]
    fn bytes_are_decoded_lossily() {
        let bytes = b"\xff\xfe SIGSEGV in worker\n";
        let r = match extract_log_bytes(&extractor(), bytes, LogOptions::default()) {
            Ok(r) => r,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(r.input_bytes, bytes.len());
        assert_eq!(r.terms.first().map(|t| t.term.as_str()), Some("SIGSEGV"));
    }

    #[test]
    fn default_extractor_works_too() {
        let Ok(e) = Extractor::default_tech() else {
            panic!("default profile")
        };
        let r = match extract_log_str(&e, "ERROR ECONNREFUSED", LogOptions::default()) {
            Ok(r) => r,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(r.profile, "default-tech");
        assert_eq!(r.terms.len(), 1);
    }

    #[test]
    fn result_round_trips_through_json() {
        let r = run("\u{1b}[31mOOMKilled\u{1b}[0m", LogOptions::default());
        let json = serde_json::to_string(&r).unwrap_or_default();
        let back: LogExtractionResult = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(e) => panic!("{e}: {json}"),
        };
        assert_eq!(back, r);
        assert!(json.contains("\"ansi_stripped\":true"), "{json}");
        assert!(json.contains("\"lines\":[1]"), "{json}");
    }
}
