//! `scratee-pdf`: page-scoped technical term extraction from PDF files.
//!
//! This adapter reads each page's text with the pure-Rust [`lopdf`] parser,
//! normalizes it (see [`normalize`]), and runs a `scratee-core`
//! [`Extractor`] on every page. `scratee-core` itself stays free of PDF code.
//!
//! # Offsets
//!
//! Every `Span` in [`PdfPageResult::terms`] is a UTF-8 byte range into that
//! page's **normalized** text, which [`read_pdf_text`] returns:
//!
//! ```
//! # #[cfg(feature = "fixtures")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use scratee_pdf::{PdfOptions, extract_pdf_bytes, read_pdf_text};
//!
//! let bytes = scratee_pdf::fixtures::text_pdf(&["Patch CVE-2026-\n18421 now."])?;
//! let extractor = scratee_core::Extractor::default_tech()?;
//! let result = extract_pdf_bytes(&bytes, &extractor, None)?;
//! let texts = read_pdf_text(&bytes, &PdfOptions::default())?;
//!
//! let page = &result.pages[0];
//! let text = &texts[0];
//! let term = &page.terms[0];
//! assert_eq!(term.term, "CVE-2026-18421");
//! assert_eq!(&text[term.spans[0].start..term.spans[0].end], "CVE-2026-18421");
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "fixtures"))]
//! # fn main() {}
//! ```
//!
//! # Guarantees
//!
//! * Deterministic: the same bytes, extractor and options always give the
//!   same result.
//! * No panics on untrusted input: malformed, truncated and encrypted files
//!   return a [`ScrateePdfError`].
//! * No logging. Error messages never contain document text or file paths.

pub mod error;
#[cfg(feature = "fixtures")]
pub mod fixtures;
pub mod normalize;
pub mod text;

use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::sync::OnceLock;

use scratee_core::scorer::{self, Occurrence};
use scratee_core::{ExtractedTerm, Extractor, Matchers, TermKind};
use serde::{Deserialize, Serialize};

pub use error::{Result, ScrateePdfError};
pub use normalize::{NormalizeOptions, normalize_text};

/// Default document-wide budget of decompressed bytes.
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Default cap on the number of pages.
pub const DEFAULT_MAX_PAGES: usize = 10_000;

/// Warning added when no page has extractable text.
pub const SCANNED_WARNING: &str =
    "no extractable text on any page: the PDF is likely scanned or image-only";

/// Options for reading PDF text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PdfOptions {
    /// Text normalization applied to each page before extraction.
    pub normalize: NormalizeOptions,
    /// Document-wide budget of decompressed bytes: page content streams,
    /// `/ToUnicode` CMaps and extracted text all count against it. Each
    /// object stream read while loading is also capped at this size.
    pub max_decompressed_bytes: usize,
    /// Maximum number of pages; more is [`ScrateePdfError::TooManyPages`].
    pub max_pages: usize,
}

impl Default for PdfOptions {
    fn default() -> Self {
        Self {
            normalize: NormalizeOptions::default(),
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_pages: DEFAULT_MAX_PAGES,
        }
    }
}

/// Terms found on one page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfPageResult {
    /// 1-indexed page number.
    pub page_number: u32,
    /// Length of the page's normalized text in bytes.
    pub input_bytes: usize,
    /// Terms ranked as `scratee-core` ranks them. Spans index into the page's
    /// normalized text (see [`read_pdf_text`]).
    pub terms: Vec<ExtractedTerm>,
    /// Deduplicated normalized tags of `terms`, in rank order.
    pub metadata_tags: Vec<String>,
}

/// One term aggregated over the whole document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfDocumentTerm {
    /// Canonical display form: the most frequent spelling in the document.
    pub term: String,
    /// Lowercase normalized tag.
    pub normalized: String,
    /// Kind assigned by the matchers.
    pub kind: TermKind,
    /// Score in `[0.0, 1.0]`, computed by the `scratee-core` scorer over all of
    /// the document's occurrences.
    pub score: f64,
    /// Number of occurrences in the document.
    pub count: usize,
    /// Pages the term appears on, ascending and deduplicated.
    pub pages: Vec<u32>,
}

/// Document-level view of a PDF extraction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfDocumentSummary {
    /// Number of pages in the PDF.
    pub total_pages: usize,
    /// Pages whose normalized text is not empty or whitespace-only.
    pub pages_with_text: usize,
    /// Total normalized text bytes across all pages.
    pub input_bytes: usize,
    /// `true` when the PDF has pages but none has extractable text, as with
    /// scanned or image-only documents.
    pub is_likely_scanned: bool,
    /// Human-readable notes about the extraction, e.g. [`SCANNED_WARNING`].
    pub warnings: Vec<String>,
    /// Terms deduplicated across pages, ranked by score desc, then term asc,
    /// then kind asc.
    pub terms: Vec<PdfDocumentTerm>,
    /// Deduplicated normalized tags of `terms`, in rank order.
    pub metadata_tags: Vec<String>,
}

/// Result of extracting terms from one PDF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfExtractionResult {
    /// `scratee-core` version that produced this result.
    pub engine_version: String,
    /// Name of the profile used.
    pub profile: String,
    /// One entry per page, in page order.
    pub pages: Vec<PdfPageResult>,
    /// Document-level aggregation.
    pub summary: PdfDocumentSummary,
}

/// Reads the normalized text of each page: element `i` is page `i + 1`.
///
/// These are the exact strings that the spans in a [`PdfPageResult`] index.
///
/// # Errors
///
/// See [`extract_pdf_bytes`].
pub fn read_pdf_text(bytes: &[u8], options: &PdfOptions) -> Result<Vec<String>> {
    let raw = text::read_pages(
        bytes,
        text::Limits {
            max_decompressed_bytes: options.max_decompressed_bytes,
            max_pages: options.max_pages,
        },
    )?;
    Ok(raw
        .iter()
        .map(|page| normalize_text(page, &options.normalize))
        .collect())
}

/// Extracts terms from an in-memory PDF with default [`PdfOptions`].
///
/// `top_k` keeps at most that many terms per page and in the summary.
///
/// # Errors
///
/// * [`ScrateePdfError::InvalidPdf`]: empty input, not a PDF, or a truncated or
///   corrupted file.
/// * [`ScrateePdfError::EncryptedPdf`]: the PDF needs a password.
/// * [`ScrateePdfError::ResourceLimit`]: decompressed content exceeds the
///   document-wide budget.
/// * [`ScrateePdfError::TooManyPages`]: the page tree exceeds the page cap.
pub fn extract_pdf_bytes(
    bytes: &[u8],
    extractor: &Extractor,
    top_k: Option<usize>,
) -> Result<PdfExtractionResult> {
    extract_pdf_bytes_with_options(bytes, extractor, top_k, &PdfOptions::default())
}

/// [`extract_pdf_bytes`] with explicit options.
///
/// # Errors
///
/// See [`extract_pdf_bytes`].
pub fn extract_pdf_bytes_with_options(
    bytes: &[u8],
    extractor: &Extractor,
    top_k: Option<usize>,
    options: &PdfOptions,
) -> Result<PdfExtractionResult> {
    let pages = read_pdf_text(bytes, options)?;
    extract_page_texts(&pages, extractor, top_k)
}

/// Reads a PDF file and extracts terms with default [`PdfOptions`].
///
/// Not available on `wasm32` targets, which have no file system: read the
/// bytes in the host and call [`extract_pdf_bytes`].
///
/// # Errors
///
/// [`ScrateePdfError::Io`] if the file cannot be read; otherwise see
/// [`extract_pdf_bytes`].
#[cfg(not(target_arch = "wasm32"))]
pub fn extract_pdf_file(
    path: &Path,
    extractor: &Extractor,
    top_k: Option<usize>,
) -> Result<PdfExtractionResult> {
    extract_pdf_file_with_options(path, extractor, top_k, &PdfOptions::default())
}

/// [`extract_pdf_file`] with explicit options.
///
/// # Errors
///
/// See [`extract_pdf_file`].
#[cfg(not(target_arch = "wasm32"))]
pub fn extract_pdf_file_with_options(
    path: &Path,
    extractor: &Extractor,
    top_k: Option<usize>,
    options: &PdfOptions,
) -> Result<PdfExtractionResult> {
    let bytes = std::fs::read(path)?;
    extract_pdf_bytes_with_options(&bytes, extractor, top_k, options)
}

/// Extracts terms from already-read page texts (element `i` is page `i + 1`).
///
/// This is the PDF-independent half of [`extract_pdf_bytes`].
///
/// # Errors
///
/// [`ScrateePdfError::Extractor`] only if `scratee-core`'s built-in matchers fail to
/// compile, which its own tests rule out.
pub fn extract_page_texts(
    pages: &[String],
    extractor: &Extractor,
    top_k: Option<usize>,
) -> Result<PdfExtractionResult> {
    let profile = extractor.profile();
    let matchers = matchers()?;

    let mut page_results = Vec::with_capacity(pages.len());
    let mut term_pages: BTreeMap<(String, TermKind), BTreeSet<u32>> = BTreeMap::new();
    let mut occurrences: Vec<Occurrence<'_>> = Vec::new();

    for (page_number, text) in (1u32..).zip(pages) {
        let result = extractor.extract(text);
        for term in &result.terms {
            term_pages
                .entry((term.normalized.clone(), term.kind))
                .or_default()
                .insert(page_number);
        }
        page_results.push(PdfPageResult {
            page_number,
            input_bytes: result.input_bytes,
            terms: result.terms,
            metadata_tags: result.metadata_tags,
        });
        // Tokenizing page by page keeps tokens and Markdown context from
        // running across page boundaries.
        occurrences.extend(
            scratee_core::tokenize(text)
                .into_iter()
                .filter_map(|token| {
                    let kind = matchers.classify(token.text, profile)?;
                    Some(Occurrence { token, kind })
                }),
        );
    }

    let mut terms: Vec<PdfDocumentTerm> = scorer::score(&occurrences, profile)
        .into_iter()
        .map(|t| PdfDocumentTerm {
            pages: term_pages
                .get(&(t.normalized.clone(), t.kind))
                .map(|set| set.iter().copied().collect())
                .unwrap_or_default(),
            term: t.term,
            normalized: t.normalized,
            kind: t.kind,
            score: t.score,
            count: t.count,
        })
        .collect();

    if let Some(k) = top_k {
        terms.truncate(k);
        for page in &mut page_results {
            page.terms.truncate(k);
            page.metadata_tags = scorer::metadata_tags(&page.terms);
        }
    }

    let total_pages = pages.len();
    let pages_with_text = pages.iter().filter(|t| !t.trim().is_empty()).count();
    let is_likely_scanned = total_pages > 0 && pages_with_text == 0;
    let mut warnings = Vec::new();
    if is_likely_scanned {
        warnings.push(SCANNED_WARNING.to_owned());
    } else if pages_with_text < total_pages {
        warnings.push(format!(
            "{} of {total_pages} pages have no extractable text",
            total_pages - pages_with_text
        ));
    }

    Ok(PdfExtractionResult {
        engine_version: scratee_core::ENGINE_VERSION.to_owned(),
        profile: profile.name.clone(),
        summary: PdfDocumentSummary {
            total_pages,
            pages_with_text,
            input_bytes: pages.iter().map(String::len).sum(),
            is_likely_scanned,
            warnings,
            metadata_tags: document_tags(&terms),
            terms,
        },
        pages: page_results,
    })
}

/// The built-in matchers, compiled once per process. They take no
/// configuration, so they match the ones inside every [`Extractor`].
fn matchers() -> Result<&'static Matchers> {
    static MATCHERS: OnceLock<Matchers> = OnceLock::new();
    if let Some(m) = MATCHERS.get() {
        return Ok(m);
    }
    let compiled = Matchers::new()?;
    Ok(MATCHERS.get_or_init(|| compiled))
}

/// Deduplicated `normalized` tags in rank order.
fn document_tags(terms: &[PdfDocumentTerm]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    terms
        .iter()
        .filter(|t| seen.insert(t.normalized.as_str()))
        .map(|t| t.normalized.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extractor() -> Extractor {
        match Extractor::default_tech() {
            Ok(e) => e,
            Err(e) => panic!("{e}"),
        }
    }

    fn pages(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|t| (*t).to_owned()).collect()
    }

    fn run(texts: &[&str], top_k: Option<usize>) -> PdfExtractionResult {
        match extract_page_texts(&pages(texts), &extractor(), top_k) {
            Ok(r) => r,
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn pages_match_core_extraction() {
        let texts = ["Use `parseFlow()` with RAG.", "RAG and ECONNREFUSED."];
        let r = run(&texts, None);
        let e = extractor();
        assert_eq!(r.pages.len(), 2);
        for (i, page) in r.pages.iter().enumerate() {
            let core = e.extract(texts[i]);
            assert_eq!(page.page_number as usize, i + 1);
            assert_eq!(page.input_bytes, texts[i].len());
            assert_eq!(page.terms, core.terms);
            assert_eq!(page.metadata_tags, core.metadata_tags);
        }
        assert_eq!(r.engine_version, scratee_core::ENGINE_VERSION);
        assert_eq!(r.profile, "default-tech");
    }

    #[test]
    fn summary_deduplicates_terms_with_pages() {
        let r = run(&["RAG and E0382", "nothing here", "RAG, RAG, E0382"], None);
        let rag = r.summary.terms.iter().find(|t| t.normalized == "rag");
        let Some(rag) = rag else {
            panic!("RAG missing: {:?}", r.summary.terms)
        };
        assert_eq!(rag.term, "RAG");
        assert_eq!(rag.kind, TermKind::Acronym);
        assert_eq!(rag.count, 3);
        assert_eq!(rag.pages, vec![1, 3]);
        let e0382 = r.summary.terms.iter().find(|t| t.normalized == "e0382");
        assert_eq!(e0382.map(|t| t.pages.clone()), Some(vec![1, 3]));
        assert_eq!(r.summary.total_pages, 3);
        assert_eq!(r.summary.pages_with_text, 3);
        assert!(!r.summary.is_likely_scanned);
        assert!(r.summary.warnings.is_empty());
    }

    #[test]
    fn summary_score_matches_core_on_single_page() {
        let text = "# RAG\nUse `E0382` and RAG with state_root.";
        let r = run(&[text], None);
        let core = extractor().extract(text);
        let summary: Vec<(&str, f64, usize)> = r
            .summary
            .terms
            .iter()
            .map(|t| (t.term.as_str(), t.score, t.count))
            .collect();
        let expected: Vec<(&str, f64, usize)> = core
            .terms
            .iter()
            .map(|t| (t.term.as_str(), t.score, t.count))
            .collect();
        assert_eq!(summary, expected);
        assert_eq!(r.summary.metadata_tags, core.metadata_tags);
    }

    #[test]
    fn tokens_do_not_join_across_pages() {
        // Page 1 ends inside an unclosed fence; page 2 must not inherit it.
        let r = run(&["```\nfoo", "RAG"], None);
        let page2 = &r.pages[1];
        assert_eq!(page2.terms.first().map(|t| t.term.as_str()), Some("RAG"));
        let core = extractor().extract("RAG");
        assert_eq!(page2.terms, core.terms);
    }

    #[test]
    fn whitespace_only_pages_count_as_scanned() {
        let r = run(&["", " \n\t "], None);
        assert_eq!(r.summary.total_pages, 2);
        assert_eq!(r.summary.pages_with_text, 0);
        assert!(r.summary.is_likely_scanned);
        assert_eq!(r.summary.warnings, vec![SCANNED_WARNING.to_owned()]);
        assert!(r.summary.terms.is_empty());
        assert!(r.pages.iter().all(|p| p.terms.is_empty()));
    }

    #[test]
    fn partially_empty_document_warns_but_is_not_scanned() {
        let r = run(&["RAG", ""], None);
        assert!(!r.summary.is_likely_scanned);
        assert_eq!(r.summary.pages_with_text, 1);
        assert_eq!(
            r.summary.warnings,
            vec!["1 of 2 pages have no extractable text".to_owned()]
        );
    }

    #[test]
    fn zero_pages_is_not_scanned() {
        let r = run(&[], None);
        assert_eq!(r.summary.total_pages, 0);
        assert!(!r.summary.is_likely_scanned);
        assert!(r.summary.warnings.is_empty());
    }

    #[test]
    fn top_k_truncates_pages_and_summary() {
        let texts = ["RAG E0382 state_root CVE-2026-18421", "BM25 TLS"];
        let full = run(&texts, None);
        let top = run(&texts, Some(2));
        assert_eq!(top.summary.terms, full.summary.terms[..2]);
        assert_eq!(top.summary.metadata_tags.len(), 2);
        for (t, f) in top.pages.iter().zip(&full.pages) {
            assert_eq!(t.terms, f.terms[..2]);
            assert_eq!(t.metadata_tags, scorer::metadata_tags(&t.terms));
        }
        let none = run(&texts, Some(0));
        assert!(none.summary.terms.is_empty() && none.summary.metadata_tags.is_empty());
        assert!(none.pages.iter().all(|p| p.terms.is_empty()));
    }

    #[test]
    fn result_round_trips_through_json() {
        let r = run(&["RAG"], None);
        let json = serde_json::to_string(&r).unwrap_or_default();
        let back: PdfExtractionResult = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(e) => panic!("{e}: {json}"),
        };
        assert_eq!(back, r);
        assert!(json.contains("\"is_likely_scanned\":false"), "{json}");
        assert!(json.contains("\"page_number\":1"), "{json}");
    }
}
