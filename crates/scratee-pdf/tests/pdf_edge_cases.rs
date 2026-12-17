//! Edge-case tests for `scratee-pdf` against PDFs generated in code
//! (`scratee_pdf::fixtures`), so no binary fixtures are checked in.

use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use scratee_core::{Extractor, TermKind};
use scratee_pdf::fixtures::{self, FixtureResult, PdfBuilder};
use scratee_pdf::{
    NormalizeOptions, PdfExtractionResult, PdfOptions, SCANNED_WARNING, ScrateePdfError,
    extract_pdf_bytes, extract_pdf_bytes_with_options, extract_pdf_file, read_pdf_text,
};

const TECH_PAGES: [&str; 3] = [
    "# Incident Report\nPatch CVE-2026-18421 and EIP-8037 before release.\nThe RAG pipeline ranks with BM25.",
    "Retry on ERR_CONNECTION_RESET or ECONNREFUSED.\nCall retryWithBackoff() and check state_root in PutObject.",
    "Appendix: CVE-2026-18421 is tracked again here.",
];

fn extractor() -> Extractor {
    match Extractor::default_tech() {
        Ok(e) => e,
        Err(e) => panic!("default profile must load: {e}"),
    }
}

fn built(result: FixtureResult) -> Vec<u8> {
    match result {
        Ok(bytes) => bytes,
        Err(e) => panic!("fixture build failed: {e}"),
    }
}

fn extract(bytes: &[u8]) -> PdfExtractionResult {
    match extract_pdf_bytes(bytes, &extractor(), None) {
        Ok(r) => r,
        Err(e) => panic!("extraction failed: {e}"),
    }
}

fn texts(bytes: &[u8], options: &PdfOptions) -> Vec<String> {
    match read_pdf_text(bytes, options) {
        Ok(t) => t,
        Err(e) => panic!("read failed: {e}"),
    }
}

/// Asserts the span invariants for every term on every page.
fn assert_spans_slice_page_text(result: &PdfExtractionResult, pages: &[String]) {
    assert_eq!(result.pages.len(), pages.len());
    for page in &result.pages {
        let text = &pages[page.page_number as usize - 1];
        assert_eq!(page.input_bytes, text.len());
        for term in &page.terms {
            assert_eq!(term.count, term.spans.len());
            for span in &term.spans {
                assert!(span.start < span.end && span.end <= text.len());
                assert!(text.is_char_boundary(span.start) && text.is_char_boundary(span.end));
                assert_eq!(
                    text[span.start..span.end].to_ascii_lowercase(),
                    term.normalized,
                    "page {} text {text:?}",
                    page.page_number
                );
            }
        }
    }
}

fn page_terms(result: &PdfExtractionResult, page_number: u32) -> Vec<(String, TermKind)> {
    result
        .pages
        .iter()
        .find(|p| p.page_number == page_number)
        .map(|p| p.terms.iter().map(|t| (t.term.clone(), t.kind)).collect())
        .unwrap_or_default()
}

fn has_term(result: &PdfExtractionResult, page_number: u32, term: &str, kind: TermKind) -> bool {
    page_terms(result, page_number).contains(&(term.to_owned(), kind))
}

fn summary_pages(result: &PdfExtractionResult, term: &str) -> Option<Vec<u32>> {
    result
        .summary
        .terms
        .iter()
        .find(|t| t.term == term)
        .map(|t| t.pages.clone())
}

fn assert_invalid(result: Result<PdfExtractionResult, ScrateePdfError>, what: &str) {
    match result {
        Err(ScrateePdfError::InvalidPdf(msg)) => assert!(!msg.is_empty(), "{what}"),
        other => panic!("{what}: expected InvalidPdf, got {other:?}"),
    }
}

/// Runs `f` on another thread and fails if it takes longer than `limit`.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(limit) {
        Ok(v) => v,
        Err(e) => panic!("did not finish within {limit:?}: {e}"),
    }
}

/// Tiny deterministic PRNG (no extra dependencies).
struct Lcg(u64);

impl Lcg {
    fn next_byte(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0.to_be_bytes()[0]
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_byte()).collect()
    }
}

// 1. Valid multi-page technical PDF.

#[test]
fn multi_page_pdf_extracts_typed_terms_with_page_numbers() {
    let bytes = built(fixtures::text_pdf(&TECH_PAGES));
    let result = extract(&bytes);
    let pages = texts(&bytes, &PdfOptions::default());

    assert_eq!(pages[0].lines().next(), Some("# Incident Report"));
    assert_spans_slice_page_text(&result, &pages);

    assert!(has_term(&result, 1, "CVE-2026-18421", TermKind::CveId));
    assert!(has_term(&result, 1, "EIP-8037", TermKind::StandardId));
    assert!(has_term(&result, 1, "RAG", TermKind::Acronym));
    assert!(has_term(&result, 1, "BM25", TermKind::Acronym));
    assert!(has_term(
        &result,
        2,
        "ERR_CONNECTION_RESET",
        TermKind::ErrorCode
    ));
    assert!(has_term(&result, 2, "ECONNREFUSED", TermKind::ErrorCode));
    assert!(has_term(
        &result,
        2,
        "retryWithBackoff()",
        TermKind::FunctionSymbol
    ));
    assert!(has_term(&result, 2, "state_root", TermKind::Identifier));
    assert!(has_term(&result, 2, "PutObject", TermKind::Identifier));
    assert!(has_term(&result, 3, "CVE-2026-18421", TermKind::CveId));
    // Sentence-initial prose is not an identifier.
    for word in ["Incident", "Report", "Patch", "Retry", "Call", "Appendix"] {
        assert!(
            result
                .pages
                .iter()
                .flat_map(|p| &p.terms)
                .all(|t| t.term != word),
            "{word} misclassified"
        );
    }

    let summary = &result.summary;
    assert_eq!(summary.total_pages, 3);
    assert_eq!(summary.pages_with_text, 3);
    assert!(!summary.is_likely_scanned);
    assert!(summary.warnings.is_empty());
    assert_eq!(
        summary.input_bytes,
        pages.iter().map(String::len).sum::<usize>()
    );
    assert_eq!(summary_pages(&result, "CVE-2026-18421"), Some(vec![1, 3]));
    assert_eq!(
        summary_pages(&result, "ERR_CONNECTION_RESET"),
        Some(vec![2])
    );
    let cve = summary.terms.iter().find(|t| t.term == "CVE-2026-18421");
    assert_eq!(cve.map(|t| t.count), Some(2));
    // Summary terms are unique per (normalized, kind) and tags are unique.
    let mut keys: Vec<_> = summary
        .terms
        .iter()
        .map(|t| (&t.normalized, t.kind))
        .collect();
    let len = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), len);
    let mut tags = summary.metadata_tags.clone();
    tags.sort();
    tags.dedup();
    assert_eq!(tags.len(), summary.metadata_tags.len());
}

#[test]
fn heading_context_survives_pdf_extraction() {
    let bytes = built(fixtures::text_pdf(&["# RAG\nRAG"]));
    let result = extract(&bytes);
    let core = extractor().extract("# RAG\nRAG\n");
    assert_eq!(result.pages[0].terms, core.terms);
}

#[test]
fn compressed_streams_give_identical_results() {
    let plain = built(fixtures::text_pdf(&TECH_PAGES));
    let compressed = built(
        TECH_PAGES
            .iter()
            .fold(PdfBuilder::new().compressed(), |b, t| b.text_page(t))
            .build(),
    );
    assert_ne!(plain, compressed);
    assert_eq!(extract(&plain), extract(&compressed));
}

#[test]
fn file_api_matches_bytes_api() {
    let bytes = built(fixtures::text_pdf(&TECH_PAGES));
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("scratee-pdf-file-api.pdf");
    if let Err(e) = std::fs::write(&path, &bytes) {
        panic!("write fixture: {e}");
    }
    match extract_pdf_file(&path, &extractor(), Some(3)) {
        Ok(r) => {
            assert_eq!(
                r,
                extract_pdf_bytes(&bytes, &extractor(), Some(3)).unwrap_or_else(|e| panic!("{e}"))
            );
            assert!(r.pages.iter().all(|p| p.terms.len() <= 3));
            assert!(r.summary.terms.len() <= 3);
        }
        Err(e) => panic!("{e}"),
    }

    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-such-file.pdf");
    assert!(matches!(
        extract_pdf_file(&missing, &extractor(), None),
        Err(ScrateePdfError::Io(_))
    ));
}

// 2. Hyphenated line-wrap rejoining.

#[test]
fn wrapped_identifiers_are_rejoined_across_line_breaks() {
    let page = "Patch CVE-2026-\n18421 now.\nSee EIP-\n8037 and the ERR_RETRY_\nEXHAUSTED path.";
    let bytes = built(fixtures::text_pdf(&[page]));
    let result = extract(&bytes);
    let pages = texts(&bytes, &PdfOptions::default());

    assert!(pages[0].contains("CVE-2026-18421 now."), "{:?}", pages[0]);
    assert_spans_slice_page_text(&result, &pages);
    assert!(has_term(&result, 1, "CVE-2026-18421", TermKind::CveId));
    assert!(has_term(&result, 1, "EIP-8037", TermKind::StandardId));
    assert!(has_term(
        &result,
        1,
        "ERR_RETRY_EXHAUSTED",
        TermKind::ErrorCode
    ));

    // Spans point at the rejoined identifiers in the normalized text.
    let cve = result.pages[0]
        .terms
        .iter()
        .find(|t| t.term == "CVE-2026-18421")
        .map(|t| t.spans[0]);
    let start = pages[0].find("CVE-2026-18421");
    assert_eq!(cve.map(|s| (s.start, s.end)), start.map(|s| (s, s + 14)));
}

#[test]
fn rejoining_can_be_disabled() {
    let page = "Patch CVE-2026-\n18421 now.\nSee EIP-\n8037 and ERR_RETRY_\nEXHAUSTED.";
    let bytes = built(fixtures::text_pdf(&[page]));
    let options = PdfOptions {
        normalize: NormalizeOptions {
            rejoin_wrapped_identifiers: false,
            ..NormalizeOptions::default()
        },
        ..PdfOptions::default()
    };
    let result = match extract_pdf_bytes_with_options(&bytes, &extractor(), None, &options) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    let found: Vec<String> = page_terms(&result, 1).into_iter().map(|(t, _)| t).collect();
    for joined in ["CVE-2026-18421", "EIP-8037", "ERR_RETRY_EXHAUSTED"] {
        assert!(!found.iter().any(|t| t == joined), "{joined} in {found:?}");
    }
    assert_spans_slice_page_text(&result, &texts(&bytes, &options));
}

#[test]
fn crlf_and_control_characters_in_pdf_text_are_normalized() {
    // `\r` at the end of a line plus the line break makes `\r\n`; `\0` and
    // other controls inside identifiers are stripped.
    let page = "Patch CVE-2026-\r\n18421 now.\nERR\0_TIME\u{1}OUT_\r\nEXCEEDED\u{c}done";
    let bytes = built(fixtures::unicode_text_pdf(&[page]));

    let raw = texts(
        &bytes,
        &PdfOptions {
            normalize: NormalizeOptions::none(),
            ..PdfOptions::default()
        },
    );
    assert!(raw[0].contains("CVE-2026-\r\n18421"), "{:?}", raw[0]);
    assert!(raw[0].contains('\0'));

    let pages = texts(&bytes, &PdfOptions::default());
    assert_eq!(
        pages[0],
        "Patch CVE-2026-18421 now.\nERR_TIMEOUT_EXCEEDED done\n"
    );
    let result = extract(&bytes);
    assert_spans_slice_page_text(&result, &pages);
    assert!(has_term(&result, 1, "CVE-2026-18421", TermKind::CveId));
    assert!(has_term(
        &result,
        1,
        "ERR_TIMEOUT_EXCEEDED",
        TermKind::ErrorCode
    ));
}

// 3. Multi-byte UTF-8 text.

#[test]
fn multibyte_text_has_no_offset_drift() {
    let page_one = "café résumé naïve — see → CVE-2026-18421 🚀 then ERR_CONNECTION_RESET\n\
                    Ünïcödé → `parseFlow()` and E0382 — done";
    let page_two = "日本語のテキスト → EIP-8037 と state_root";
    let bytes = built(fixtures::unicode_text_pdf(&[page_one, page_two]));
    let result = extract(&bytes);
    let pages = texts(&bytes, &PdfOptions::default());

    // The text round-trips exactly (plus the final line break from `ET`).
    assert_eq!(pages[0], format!("{page_one}\n"));
    assert_eq!(pages[1], format!("{page_two}\n"));
    assert_spans_slice_page_text(&result, &pages);

    for (page, term, kind) in [
        (1, "CVE-2026-18421", TermKind::CveId),
        (1, "ERR_CONNECTION_RESET", TermKind::ErrorCode),
        (1, "parseFlow()", TermKind::FunctionSymbol),
        (1, "E0382", TermKind::ErrorCode),
        (2, "EIP-8037", TermKind::StandardId),
        (2, "state_root", TermKind::Identifier),
    ] {
        assert!(has_term(&result, page, term, kind), "{term}");
        let span = result.pages[page as usize - 1]
            .terms
            .iter()
            .find(|t| t.term == term)
            .map(|t| t.spans[0]);
        let text = &pages[page as usize - 1];
        let expected = text.find(term).map(|s| (s, s + term.len()));
        assert_eq!(span.map(|s| (s.start, s.end)), expected, "{term}");
    }
}

#[test]
fn win_ansi_accents_and_dashes_decode() {
    let page = "café résumé — CVE-2026-18421 – done";
    let bytes = built(fixtures::text_pdf(&[page]));
    let pages = texts(&bytes, &PdfOptions::default());
    assert_eq!(pages[0], format!("{page}\n"));
    let result = extract(&bytes);
    assert_spans_slice_page_text(&result, &pages);
    assert!(has_term(&result, 1, "CVE-2026-18421", TermKind::CveId));
}

// 4. Scanned / image-only PDF.

#[test]
fn image_only_pdf_is_likely_scanned() {
    let bytes = built(fixtures::image_only_pdf(3));
    let result = extract(&bytes);
    assert_eq!(result.summary.total_pages, 3);
    assert_eq!(result.summary.pages_with_text, 0);
    assert!(result.summary.is_likely_scanned);
    assert_eq!(result.summary.warnings, vec![SCANNED_WARNING.to_owned()]);
    assert!(result.summary.terms.is_empty());
    assert!(result.summary.metadata_tags.is_empty());
    assert_eq!(result.summary.input_bytes, 0);
    assert_eq!(result.pages.len(), 3);
    for (i, page) in result.pages.iter().enumerate() {
        assert_eq!(page.page_number as usize, i + 1);
        assert_eq!(page.input_bytes, 0);
        assert!(page.terms.is_empty());
    }
}

#[test]
fn blank_and_whitespace_pages_are_likely_scanned() {
    let bytes = built(
        PdfBuilder::new()
            .blank_page()
            .text_page("   ")
            .image_page()
            .build(),
    );
    let result = extract(&bytes);
    assert_eq!(result.summary.total_pages, 3);
    assert!(result.summary.is_likely_scanned);
    assert!(result.summary.terms.is_empty());
}

#[test]
fn mixed_scanned_and_text_pages_are_not_scanned() {
    let bytes = built(PdfBuilder::new().image_page().text_page("RAG").build());
    let result = extract(&bytes);
    assert!(!result.summary.is_likely_scanned);
    assert_eq!(result.summary.pages_with_text, 1);
    assert_eq!(summary_pages(&result, "RAG"), Some(vec![2]));
    assert_eq!(result.summary.warnings.len(), 1);
}

// 5. Empty file and non-PDF bytes.

#[test]
fn empty_and_non_pdf_bytes_are_invalid() {
    let e = extractor();
    let mut rng = Lcg(0x7ee_7df);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("plain text", b"CVE-2026-18421 is not a PDF.\n".to_vec()),
        ("markdown", b"# RAG\n`parseFlow()`\n".to_vec()),
        ("json", br#"{"text":"RAG"}"#.to_vec()),
        ("random bytes", rng.bytes(4096)),
        ("header only", b"%PDF-1.7".to_vec()),
        (
            "header and garbage",
            [b"%PDF-1.4\n".as_slice(), &rng.bytes(2048)].concat(),
        ),
        (
            "utf-16 text",
            "%PDF-1.4"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        ),
    ];
    for (name, bytes) in cases {
        assert_invalid(extract_pdf_bytes(&bytes, &e, None), name);
    }
}

// 6. Corrupted / truncated PDF.

#[test]
fn truncated_mid_stream_is_an_error() {
    let bytes = built(fixtures::text_pdf(&TECH_PAGES));
    let Some(stream_at) = bytes.windows(6).position(|w| w == b"stream") else {
        panic!("fixture has no stream");
    };
    let cut = bytes[..stream_at + 20].to_vec();
    assert!(cut.starts_with(b"%PDF-1.5"));
    let result = within(Duration::from_secs(10), move || {
        extract_pdf_bytes(&cut, &extractor(), None)
    });
    assert_invalid(result, "truncated mid-stream");
}

#[test]
fn every_truncation_point_returns_without_panic_or_hang() {
    let bytes = built(
        TECH_PAGES
            .iter()
            .fold(PdfBuilder::new().compressed(), |b, t| b.text_page(t))
            .build(),
    );
    let (failed, recovered) = within(Duration::from_secs(120), move || {
        let e = extractor();
        let (mut failed, mut recovered) = (0usize, 0usize);
        for len in 0..bytes.len() {
            let cut = &bytes[..len];
            match extract_pdf_bytes(cut, &e, None) {
                // Recovering what survived is fine, as long as the result
                // stays self-consistent.
                Ok(r) => {
                    recovered += 1;
                    assert!(r.pages.len() <= TECH_PAGES.len(), "cut at {len}");
                    let pages = read_pdf_text(cut, &PdfOptions::default())
                        .unwrap_or_else(|err| panic!("cut at {len}: {err}"));
                    assert_spans_slice_page_text(&r, &pages);
                }
                Err(ScrateePdfError::InvalidPdf(_)) => failed += 1,
                Err(other) => panic!("cut at {len}: unexpected {other:?}"),
            }
        }
        (failed, recovered)
    });
    assert!(
        failed > 0,
        "no truncation point failed ({recovered} recovered)"
    );
}

#[test]
fn corrupted_bytes_inside_a_valid_pdf_do_not_panic() {
    let bytes = built(fixtures::text_pdf(&TECH_PAGES));
    let mut rng = Lcg(42);
    within(Duration::from_secs(60), move || {
        let e = extractor();
        for round in 0..200 {
            let mut damaged = bytes.clone();
            for _ in 0..8 {
                let at = (usize::from(rng.next_byte()) << 8 | usize::from(rng.next_byte()))
                    % damaged.len();
                damaged[at] = rng.next_byte();
            }
            // Either outcome is fine; panicking or hanging is not.
            if let Ok(r) = extract_pdf_bytes(&damaged, &e, None) {
                for page in &r.pages {
                    assert!(page.page_number >= 1, "round {round}");
                }
            }
        }
    });
}

#[test]
fn decompression_limit_is_enforced() {
    let bytes = built(
        PdfBuilder::new()
            .compressed()
            .text_page(&"RAG ".repeat(2_000))
            .build(),
    );
    let options = PdfOptions {
        max_decompressed_bytes: 1_024,
        ..PdfOptions::default()
    };
    match extract_pdf_bytes_with_options(&bytes, &extractor(), None, &options) {
        Err(ScrateePdfError::ResourceLimit { limit }) => assert_eq!(limit, 1_024),
        other => panic!("expected ResourceLimit, got {other:?}"),
    }
    assert!(extract_pdf_bytes(&bytes, &extractor(), None).is_ok());
}

// 7. Password-protected / encrypted PDF.

#[test]
fn password_protected_pdf_is_rejected() {
    let bytes = built(fixtures::encrypted_pdf(&TECH_PAGES, "user-secret"));
    assert!(bytes.windows(8).any(|w| w == b"/Encrypt"));
    let result = within(Duration::from_secs(10), move || {
        extract_pdf_bytes(&bytes, &extractor(), None)
    });
    assert!(
        matches!(result, Err(ScrateePdfError::EncryptedPdf)),
        "{result:?}"
    );
}

#[test]
fn owner_password_only_pdf_is_readable() {
    // An empty user password means any reader can open the file.
    let bytes = built(
        PdfBuilder::new()
            .text_page(TECH_PAGES[0])
            .encrypted("", "owner-secret")
            .build(),
    );
    assert!(bytes.windows(8).any(|w| w == b"/Encrypt"));
    let result = extract(&bytes);
    assert!(has_term(&result, 1, "CVE-2026-18421", TermKind::CveId));
    assert_spans_slice_page_text(&result, &texts(&bytes, &PdfOptions::default()));
}

// 8. Determinism.

#[test]
fn extraction_is_deterministic() {
    let e = extractor();
    for bytes in [
        built(fixtures::text_pdf(&TECH_PAGES)),
        built(fixtures::unicode_text_pdf(&[
            "café → CVE-2026-18421",
            "RAG",
        ])),
        built(fixtures::image_only_pdf(2)),
    ] {
        let res1 = extract_pdf_bytes(&bytes, &e, None).map_err(|e| e.to_string());
        let res2 = extract_pdf_bytes(&bytes, &e, None).map_err(|e| e.to_string());
        assert_eq!(res1, res2);
        let json1 = serde_json::to_string(&res1.ok()).unwrap_or_default();
        let json2 = serde_json::to_string(&res2.ok()).unwrap_or_default();
        assert_eq!(json1, json2);
    }
}

// Adversarial inputs. These PDFs are assembled directly with `lopdf` so they
// can carry structures the fixture builder never produces.

mod adversarial {
    use std::io::Write;

    use lopdf::{Dictionary, Document, Object, ObjectId, Stream, dictionary};

    use super::*;

    /// Assembles a PDF from page dictionaries produced by `make_pages`.
    /// `Type`, `Parent` and `MediaBox` are filled in.
    fn custom_pdf(make_pages: impl FnOnce(&mut Document) -> Vec<Dictionary>) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let mut kids = Vec::new();
        for mut page in make_pages(&mut doc) {
            page.set("Type", "Page");
            page.set("Parent", pages_id);
            page.set("MediaBox", vec![0.into(), 0.into(), 612.into(), 792.into()]);
            kids.push(Object::Reference(doc.add_object(page)));
        }
        let count = i64::try_from(kids.len()).unwrap_or(i64::MAX);
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! { "Type" => "Pages", "Kids" => kids, "Count" => count }),
        );
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog);
        let mut out = Vec::new();
        if let Err(e) = doc.save_to(&mut out) {
            panic!("save: {e}");
        }
        out
    }

    fn win_ansi_font(doc: &mut Document) -> ObjectId {
        doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
        })
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        if let Err(e) = encoder.write_all(data) {
            panic!("zlib: {e}");
        }
        encoder.finish().unwrap_or_else(|e| panic!("zlib: {e}"))
    }

    fn flate_stream(data: &[u8]) -> Stream {
        Stream::new(dictionary! { "Filter" => "FlateDecode" }, zlib(data))
    }

    /// A page showing `text` with font `/F1`, plus whatever `extra` adds.
    fn text_page(doc: &mut Document, text: &str, font: ObjectId) -> Dictionary {
        let content = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
        let content_id = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
        dictionary! {
            "Contents" => content_id,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
        }
    }

    fn with_budget(max_decompressed_bytes: usize) -> PdfOptions {
        PdfOptions {
            max_decompressed_bytes,
            ..PdfOptions::default()
        }
    }

    fn run(bytes: Vec<u8>, options: PdfOptions) -> Result<PdfExtractionResult, ScrateePdfError> {
        within(Duration::from_secs(20), move || {
            extract_pdf_bytes_with_options(&bytes, &extractor(), None, &options)
        })
    }

    /// Runs `f` on a thread with a 1 MiB stack, the size of the main thread
    /// on Windows, where `scratee` extracts.
    fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let handle = thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(f)
            .unwrap_or_else(|e| panic!("spawn: {e}"));
        handle.join().unwrap_or_else(|_| panic!("thread panicked"))
    }

    const MIB: usize = 1024 * 1024;

    /// 512,000 bytes of no-op operators: about half the 1 MiB budget.
    fn padded_content() -> Vec<u8> {
        let mut content = b"BT /F1 12 Tf 72 720 Td (RAG) Tj ET\n".to_vec();
        content.extend(b"q Q\n".repeat(128_000 - 9));
        content
    }

    // `normalize_text` stays linear on its worst inputs.

    #[test]
    fn rejoin_is_linear_on_chained_breaks() {
        for unit in ["A_\n", "AA-\n", "A_ \t\r\n", "x\n"] {
            let text = unit.repeat(100_000);
            let out = within(Duration::from_secs(2), move || {
                scratee_pdf::normalize_text(&text, &NormalizeOptions::default())
            });
            assert!(!out.is_empty(), "{unit:?}");
        }
    }

    // Deep nesting must not overflow the stack.

    #[test]
    fn deeply_nested_content_stream_does_not_overflow() {
        for (open, close) in [("[", "]"), ("<<", ">>"), ("[<<", ">>]")] {
            let content = format!(
                "BT /F1 12 Tf ({}) Tj {}{} ET",
                "RAG",
                open.repeat(10_000),
                close.repeat(10_000)
            );
            let bytes = custom_pdf(|doc| {
                let font = win_ansi_font(doc);
                let content_id = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
                vec![dictionary! {
                    "Contents" => content_id,
                    "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
                }]
            });
            let result = on_small_stack(move || extract_pdf_bytes(&bytes, &extractor(), None));
            assert!(
                matches!(result, Ok(_) | Err(ScrateePdfError::InvalidPdf(_))),
                "{open}: {result:?}"
            );
        }
    }

    #[test]
    fn deeply_nested_page_object_does_not_overflow() {
        let bytes = custom_pdf(|doc| {
            let font = win_ansi_font(doc);
            let mut page = text_page(doc, "RAG", font);
            page.set("Probe", 0);
            vec![page]
        });
        let Some(at) = bytes.windows(8).position(|w| w == b"/Probe 0") else {
            panic!("probe marker not found");
        };
        // Splicing shifts every later offset, so `lopdf` must also rebuild
        // the cross-reference table.
        let nested = format!("/Probe {}{}", "[".repeat(10_000), "]".repeat(10_000));
        let spliced = [&bytes[..at], nested.as_bytes(), &bytes[at + 8..]].concat();
        let result = on_small_stack(move || extract_pdf_bytes(&spliced, &extractor(), None));
        assert!(
            matches!(result, Ok(_) | Err(ScrateePdfError::InvalidPdf(_))),
            "{result:?}"
        );
    }

    // Shared content is charged every time it is used.

    #[test]
    fn content_stream_shared_by_500_pages_hits_the_budget() {
        let bytes = custom_pdf(|doc| {
            let font = win_ansi_font(doc);
            let content_id = doc.add_object(flate_stream(&padded_content()));
            (0..500)
                .map(|_| {
                    dictionary! {
                        "Contents" => content_id,
                        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
                    }
                })
                .collect()
        });
        assert!(bytes.len() < 200_000, "{}", bytes.len());
        match run(bytes, with_budget(MIB)) {
            Err(ScrateePdfError::ResourceLimit { limit }) => assert_eq!(limit, MIB),
            other => panic!("expected ResourceLimit, got {other:?}"),
        }
    }

    #[test]
    fn content_stream_repeated_in_one_contents_array_hits_the_budget() {
        let bytes = custom_pdf(|doc| {
            let font = win_ansi_font(doc);
            let content_id = doc.add_object(flate_stream(&padded_content()));
            let contents: Vec<Object> = (0..500).map(|_| content_id.into()).collect();
            vec![dictionary! {
                "Contents" => contents,
                "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
            }]
        });
        assert!(matches!(
            run(bytes, with_budget(MIB)),
            Err(ScrateePdfError::ResourceLimit { .. })
        ));
    }

    #[test]
    fn two_pages_of_shared_content_fit_the_budget() {
        let bytes = custom_pdf(|doc| {
            let font = win_ansi_font(doc);
            let content_id = doc.add_object(flate_stream(&padded_content()));
            (0..2)
                .map(|_| {
                    dictionary! {
                        "Contents" => content_id,
                        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
                    }
                })
                .collect()
        });
        let result = run(bytes, with_budget(MIB)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(summary_pages(&result, "RAG"), Some(vec![1, 2]));
    }

    /// A Type0 font whose `/ToUnicode` CMap decompresses to about 500 KB.
    fn big_cmap(doc: &mut Document) -> ObjectId {
        let mut cmap = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             /CMapName /Big def\n/CMapType 2 def\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
             3 beginbfchar\n<0052> <0052>\n<0041> <0041>\n<0047> <0047>\nendbfchar\n",
        );
        cmap.push_str(&"\n".repeat(500_000));
        cmap.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
        doc.add_object(flate_stream(cmap.as_bytes()))
    }

    fn type0_font(cmap_id: ObjectId) -> Dictionary {
        dictionary! {
            "Type" => "Font",
            "Subtype" => "Type0",
            "BaseFont" => "Big",
            "Encoding" => "Identity-H",
            "ToUnicode" => cmap_id,
        }
    }

    /// One page whose resources name 500 fonts, made by `font_for(i)`.
    fn page_with_500_fonts(
        doc: &mut Document,
        font_for: impl Fn(&mut Document, usize) -> Object,
    ) -> Dictionary {
        let mut fonts = Dictionary::new();
        for i in 0..500 {
            let font = font_for(doc, i);
            fonts.set(format!("F{i}"), font);
        }
        // `RAG` as two-byte codes.
        let content = b"BT /F7 12 Tf 72 720 Td <005200410047> Tj ET".to_vec();
        let content_id = doc.add_object(Stream::new(dictionary! {}, content));
        dictionary! {
            "Contents" => content_id,
            "Resources" => dictionary! { "Font" => fonts },
        }
    }

    #[test]
    fn one_font_aliased_by_500_names_is_decoded_once() {
        let bytes = custom_pdf(|doc| {
            let cmap = big_cmap(doc);
            let font = doc.add_object(type0_font(cmap));
            vec![page_with_500_fonts(doc, |_, _| font.into())]
        });
        let result = run(bytes, with_budget(MIB)).unwrap_or_else(|e| panic!("{e}"));
        assert!(has_term(&result, 1, "RAG", TermKind::Acronym));
    }

    #[test]
    fn cmap_shared_by_500_fonts_hits_the_budget() {
        let bytes = custom_pdf(|doc| {
            let cmap = big_cmap(doc);
            vec![page_with_500_fonts(doc, |doc, _| {
                doc.add_object(type0_font(cmap)).into()
            })]
        });
        assert!(matches!(
            run(bytes, with_budget(MIB)),
            Err(ScrateePdfError::ResourceLimit { .. })
        ));
    }

    #[test]
    fn cmap_shared_by_500_inline_fonts_hits_the_budget() {
        let bytes = custom_pdf(|doc| {
            let cmap = big_cmap(doc);
            vec![page_with_500_fonts(doc, |_, _| type0_font(cmap).into())]
        });
        assert!(matches!(
            run(bytes, with_budget(MIB)),
            Err(ScrateePdfError::ResourceLimit { .. })
        ));
    }

    #[test]
    fn page_cap_is_enforced() {
        let bytes = built(fixtures::text_pdf(&["RAG"; 5]));
        let capped = PdfOptions {
            max_pages: 4,
            ..PdfOptions::default()
        };
        assert!(matches!(
            run(bytes.clone(), capped),
            Err(ScrateePdfError::TooManyPages { limit: 4 })
        ));
        let exact = PdfOptions {
            max_pages: 5,
            ..PdfOptions::default()
        };
        assert_eq!(run(bytes, exact).map(|r| r.pages.len()).ok(), Some(5));
    }

    // Damaged or malformed content streams.

    #[test]
    fn corrupt_flate_content_is_invalid_not_blank() {
        for data in [
            b"this is not zlib data at all".to_vec(),
            vec![0x78, 0x9c, 0xff, 0xff, 0xff, 0xff],
        ] {
            let bytes = custom_pdf(|doc| {
                let font = win_ansi_font(doc);
                let content_id =
                    doc.add_object(Stream::new(dictionary! { "Filter" => "FlateDecode" }, data));
                vec![dictionary! {
                    "Contents" => content_id,
                    "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
                }]
            });
            match run(bytes, PdfOptions::default()) {
                Err(ScrateePdfError::InvalidPdf(msg)) => {
                    assert!(msg.contains("corrupted content stream"), "{msg}");
                }
                other => panic!("expected InvalidPdf, got {other:?}"),
            }
        }
    }

    #[test]
    fn valid_compressed_empty_content_is_a_blank_page() {
        let bytes = custom_pdf(|doc| {
            let content_id = doc.add_object(flate_stream(b""));
            vec![dictionary! { "Contents" => content_id }]
        });
        let result = run(bytes, PdfOptions::default()).unwrap_or_else(|e| panic!("{e}"));
        assert!(result.summary.is_likely_scanned);
    }

    /// Builds the `/Contents` value for a page.
    type ContentsFn = Box<dyn Fn(&mut Document) -> Object>;

    #[test]
    fn malformed_contents_entries_are_invalid() {
        let cases: Vec<(&str, ContentsFn)> = vec![
            ("integer", Box::new(|_| Object::Integer(42))),
            ("name", Box::new(|_| Object::Name(b"Oops".to_vec()))),
            (
                "array of integers",
                Box::new(|_| vec![Object::Integer(42)].into()),
            ),
            (
                "missing reference",
                Box::new(|_| Object::Reference((9_999, 0))),
            ),
            (
                "reference to a non-stream",
                Box::new(|doc| doc.add_object(Object::Integer(42)).into()),
            ),
            (
                "array with a missing reference",
                Box::new(|_| vec![Object::Reference((9_999, 0))].into()),
            ),
        ];
        for (name, contents) in cases {
            let bytes = custom_pdf(|doc| {
                let value = contents(doc);
                vec![dictionary! { "Contents" => value }]
            });
            match run(bytes, PdfOptions::default()) {
                Err(ScrateePdfError::InvalidPdf(msg)) => {
                    assert!(msg.contains("/Contents"), "{name}: {msg}");
                }
                other => panic!("{name}: expected InvalidPdf, got {other:?}"),
            }
        }
    }

    #[test]
    fn null_or_absent_contents_is_a_blank_page() {
        let bytes = custom_pdf(|_| {
            vec![
                dictionary! { "Contents" => Object::Null },
                Dictionary::new(),
            ]
        });
        let result = run(bytes, PdfOptions::default()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(result.summary.total_pages, 2);
        assert!(result.summary.is_likely_scanned);
    }

    #[test]
    fn horizontal_td_and_tm_insert_spaces_and_bare_urls_are_skipped() {
        // Reproduces LaTeX-style font switches on the same line:
        // horizontal `Td` (`ty == 0`) and same-line `Tm` (`y` unchanged, `x` moved).
        let bytes = custom_pdf(|doc| {
            let font = win_ansi_font(doc);
            let content = concat!(
                "BT /F1 10 Tf 72 720 Td ",
                "(URL) Tj 24 0 Td (https://papers.ssrn.com/sol3/papers.cfm?abstract_id=3698410) Tj ",
                "0 -14 Td (payments.) Tj 42 0 Td (SSRN) Tj ",
                "1 0 0 1 72 690 Tm (In) Tj 1 0 0 1 90 690 Tm (Bitcoin) Tj ",
                "0 -14 Td (ERC-20 tokens issued by Example, LLC) Tj ET"
            );
            let content_id =
                doc.add_object(Stream::new(dictionary! {}, content.as_bytes().to_vec()));
            vec![dictionary! {
                "Contents" => content_id,
                "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
            }]
        });

        let pages = texts(&bytes, &PdfOptions::default());
        assert!(
            pages[0].contains("URL https://papers.ssrn.com/sol3/papers.cfm?abstract_id=3698410"),
            "{:?}",
            pages[0]
        );
        assert!(pages[0].contains("payments. SSRN"), "{:?}", pages[0]);
        assert!(pages[0].contains("In Bitcoin"), "{:?}", pages[0]);

        let result = run(bytes, PdfOptions::default()).unwrap_or_else(|e| panic!("{e}"));
        assert_spans_slice_page_text(&result, &pages);

        assert!(has_term(&result, 1, "SSRN", TermKind::Acronym));
        assert!(has_term(&result, 1, "ERC-20", TermKind::StandardId));
        let found: Vec<String> = page_terms(&result, 1).into_iter().map(|(t, _)| t).collect();
        for noise in ["URLhttps", "InBitcoin", "abstract_id", "LLC"] {
            assert!(!found.iter().any(|t| t == noise), "{noise} in {found:?}");
        }
    }
}

// ---- LaTeX small caps ------------------------------------------------------------

/// A USENIX/ACM-style bibliography as PDF text extraction returns it: each
/// small-caps surname and venue split after its first capital.
const SMALL_CAPS_BIBLIOGRAPHY: &str = "References\n\
[1] O NGARO , D., AND O USTERHOUT , J. In search of an understandable consensus algorithm. In Proc. ATC (2014), USENIX.\n\
[2] L ISKOV , B., AND C OWLING , J. Viewstamped replication revisited. Tech. rep., MIT, 2012.\n\
[3] R UMBLE , S. M., AND O USTERHOUT , J. Log-structured memory for DRAM storage. In Proc. FAST (2014).\n\
[4] M ORARU , I., A NDERSEN , D. G., AND K AMINSKY , M. There is more consensus in egalitarian parliaments. In Proc. SOSP (2013).\n\
[5] A GRAWAL , M. K., AND D OUCEUR , J. R. In Proc. E UROSYS (2011). A TCP and RPC study on A GPU cluster.\n";

#[test]
fn latex_small_caps_do_not_become_acronyms() {
    let bytes = built(fixtures::text_pdf(&[SMALL_CAPS_BIBLIOGRAPHY]));
    let pages = texts(&bytes, &PdfOptions::default());
    let result = extract(&bytes);
    assert_spans_slice_page_text(&result, &pages);

    let page = &pages[0];
    for joined in [
        "Ongaro",
        "Ousterhout",
        "Liskov",
        "Rumble",
        "Moraru",
        "Agrawal",
        "Eurosys",
    ] {
        assert!(page.contains(joined), "{joined} missing from {page:?}");
    }
    assert!(page.contains("A TCP") && page.contains("A GPU"), "{page:?}");

    let page_terms: Vec<&str> = result.pages[0]
        .terms
        .iter()
        .map(|t| t.term.as_str())
        .collect();
    let doc_terms: Vec<&str> = result
        .summary
        .terms
        .iter()
        .map(|t| t.term.as_str())
        .collect();
    for bogus in [
        "NGARO",
        "USTERHOUT",
        "ISKOV",
        "OWLING",
        "UMBLE",
        "ORARU",
        "NDERSEN",
        "AMINSKY",
        "GRAWAL",
        "OUCEUR",
        "UROSYS",
        "ROSYS",
    ] {
        let tag = bogus.to_ascii_lowercase();
        assert!(!page_terms.contains(&bogus), "{bogus} in {page_terms:?}");
        assert!(!doc_terms.contains(&bogus), "{bogus} in {doc_terms:?}");
        assert!(!result.pages[0].metadata_tags.contains(&tag), "{tag}");
        assert!(!result.summary.metadata_tags.contains(&tag), "{tag}");
    }
    // Real acronyms survive, including `TCP` and `GPU` after the article `A`.
    for kept in [
        "TCP", "GPU", "RPC", "SOSP", "USENIX", "DRAM", "FAST", "ATC", "MIT",
    ] {
        assert!(
            doc_terms.contains(&kept),
            "{kept} missing from {doc_terms:?}"
        );
    }
    // 2-letter author initials (`J. R.` here, `J.R.` elsewhere) are not acronyms.
    assert!(!doc_terms.iter().any(|t| t.contains('.')), "{doc_terms:?}");

    // With the pass off, the split tails do become acronyms.
    let raw_options = PdfOptions {
        normalize: NormalizeOptions {
            rejoin_small_caps: false,
            ..NormalizeOptions::default()
        },
        ..PdfOptions::default()
    };
    let raw = match extract_pdf_bytes_with_options(&bytes, &extractor(), None, &raw_options) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert!(raw.summary.terms.iter().any(|t| t.term == "NGARO"));
}
