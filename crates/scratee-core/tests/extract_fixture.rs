//! Milestone 2 integration tests: full extraction on `fixtures/sample-doc.md`.

use scratee_core::{ExtractionResult, Extractor, TermKind};

use TermKind::{Acronym, CveId, ErrorCode, FunctionSymbol, Identifier, StandardId};

const SAMPLE: &str = include_str!("../../../fixtures/sample-doc.md");

fn extract(input: &str) -> ExtractionResult {
    match Extractor::default_tech() {
        Ok(e) => e.extract(input),
        Err(e) => panic!("default profile must load: {e}"),
    }
}

#[test]
fn every_span_slices_cleanly_into_the_original_input() {
    let r = extract(SAMPLE);
    assert!(!r.terms.is_empty());
    for t in &r.terms {
        assert_eq!(t.count, t.spans.len(), "{}", t.term);
        assert!(
            t.spans.windows(2).all(|w| w[0].start < w[1].start),
            "spans of {} not sorted",
            t.term
        );
        for s in &t.spans {
            assert!(s.start < s.end && s.end <= SAMPLE.len(), "{s:?}");
            assert!(SAMPLE.is_char_boundary(s.start), "{s:?}");
            assert!(SAMPLE.is_char_boundary(s.end), "{s:?}");
            let raw = &SAMPLE[s.start..s.end];
            assert!(!raw.is_empty());
            assert_eq!(raw.to_ascii_lowercase(), t.normalized, "span {s:?}");
        }
    }
}

#[test]
fn spans_of_single_spelling_terms_equal_the_term() {
    let r = extract(SAMPLE);
    for t in &r.terms {
        for s in &t.spans {
            assert_eq!(&SAMPLE[s.start..s.end], t.term);
        }
    }
}

#[test]
fn extraction_is_deterministic() {
    let a = extract(SAMPLE);
    let b = extract(SAMPLE);
    assert_eq!(a, b);
    let ja = serde_json::to_string(&a).unwrap_or_default();
    let jb = serde_json::to_string(&b).unwrap_or_default();
    assert!(!ja.is_empty());
    assert_eq!(ja, jb, "serialized output must be byte-identical");
}

#[test]
fn result_metadata() {
    let r = extract(SAMPLE);
    assert_eq!(r.engine_version, scratee_core::ENGINE_VERSION);
    assert_eq!(r.profile, "default-tech");
    assert_eq!(r.input_bytes, SAMPLE.len());
}

#[test]
fn expected_terms_and_kinds() {
    let r = extract(SAMPLE);
    let expected: &[(&str, TermKind, usize)] = &[
        ("CVE-2026-18421", CveId, 1),
        ("EIP-8037", StandardId, 1),
        ("RFC-9110", StandardId, 1),
        ("CWE-79", CveId, 1),
        ("ERR_CONNECTION_RESET", ErrorCode, 1),
        ("ECONNREFUSED", ErrorCode, 1),
        ("E0382", ErrorCode, 1),
        ("HTTP_429", ErrorCode, 1),
        ("ERR_RETRY_EXHAUSTED", ErrorCode, 1),
        ("retryWithBackoff()", FunctionSymbol, 1),
        ("parseFlow()", FunctionSymbol, 1),
        ("SlowDown", Identifier, 1),
        ("PutObject", Identifier, 1),
        ("state_root", Identifier, 1),
        ("sync_ledger_state", Identifier, 1),
        ("max_retry_count", Identifier, 2),
        ("PascalCase", Identifier, 1),
        ("RAG", Acronym, 2),
        ("BM25", Acronym, 1),
        ("TLS", Acronym, 1),
        ("L2", Acronym, 1),
        ("S3", Acronym, 1),
    ];
    for &(term, kind, count) in expected {
        let found = r.terms.iter().find(|t| t.term == term);
        let Some(found) = found else {
            panic!("missing term {term:?}")
        };
        assert_eq!((found.kind, found.count), (kind, count), "{term}");
        assert_eq!(found.normalized, term.to_ascii_lowercase());
    }
    assert_eq!(r.terms.len(), expected.len(), "unexpected extra terms");
}

#[test]
fn prose_and_stopwords_are_not_extracted() {
    let r = extract(SAMPLE);
    for word in [
        "However",
        "Because",
        "Therefore",
        "Note",
        "When",
        "If",
        "On",
        "Linux",
        "Normal",
        "English",
        "Multi-byte",
        "NOT",
        "UTF",
        "café",
        "résumé",
        "naïve",
        "rust",
        "static",
        "Result",
        "Ok",
        "Err",
        "v2",
    ] {
        assert!(
            r.terms.iter().all(|t| t.term != word),
            "{word:?} should not be a term"
        );
    }
}

#[test]
fn ranking_is_sorted_and_scores_are_normalized() {
    let r = extract(SAMPLE);
    for t in &r.terms {
        assert!((0.0..=1.0).contains(&t.score), "{}: {}", t.term, t.score);
    }
    for w in r.terms.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        let ordered = a.score > b.score
            || (a.score == b.score && (a.term < b.term || (a.term == b.term && a.kind < b.kind)));
        assert!(
            ordered,
            "{} ({}) before {} ({})",
            a.term, a.score, b.term, b.score
        );
    }
}

#[test]
fn heading_and_frequency_boosts_rank_rag_first() {
    // RAG appears twice, once in the H1 heading: highest raw score in the doc
    // (0.70 * (1 + ln 2) * 1.35) beats a single inline-code CVE (1.00 * 1.25).
    let r = extract(SAMPLE);
    assert_eq!(r.terms.first().map(|t| t.term.as_str()), Some("RAG"));
    assert_eq!(r.metadata_tags.first().map(String::as_str), Some("rag"));
}

#[test]
fn metadata_tags_follow_rank_order_without_duplicates() {
    let r = extract(SAMPLE);
    let mut expected: Vec<String> = Vec::new();
    for t in &r.terms {
        if !expected.contains(&t.normalized) {
            expected.push(t.normalized.clone());
        }
    }
    assert_eq!(r.metadata_tags, expected);
}

#[test]
fn crlf_input_yields_same_terms_with_valid_spans() {
    let lf = SAMPLE.replace("\r\n", "\n");
    let crlf = lf.replace('\n', "\r\n");
    let a = extract(&lf);
    let b = extract(&crlf);
    let summary = |r: &ExtractionResult| -> Vec<(String, TermKind, usize, String)> {
        r.terms
            .iter()
            .map(|t| (t.term.clone(), t.kind, t.count, format!("{:.6}", t.score)))
            .collect()
    };
    assert_eq!(summary(&a), summary(&b));
    for t in &b.terms {
        for s in &t.spans {
            assert_eq!(crlf[s.start..s.end].to_ascii_lowercase(), t.normalized);
        }
    }
}

#[test]
fn json_shape_uses_snake_case_kinds() {
    let r = extract("`parseFlow()`");
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(json.contains(r#""kind":"function_symbol""#), "{json}");
    assert!(json.contains(r#""spans":[{"start":1,"end":12}]"#), "{json}");
}
