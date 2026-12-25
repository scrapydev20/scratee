//! Phase 3 Golden-File Log Test Suite.
//!
//! Enforces three checks per paired fixture under `tests/golden_logs/`:
//! 1. **Recall**: every item in `expected_extracted` is present (surface or canonical form).
//! 2. **Zero-noise**: zero items from `expected_ignored` appear in the output.
//! 3. **Span integrity**: `&raw_input[span.start..span.end] == term.term` for
//!    every emitted raw-line span, and `&normalized.text[span.start..span.end]`
//!    matches every normalized span.

use std::path::Path;

use scratee_log::{LogOptions, extract_log_str, logs_extractor, normalize_log_with};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenExpectation {
    expected_extracted: Vec<String>,
    expected_ignored: Vec<String>,
}

fn run_golden_fixture(input_name: &str, expected_name: &str, expect_raw_spans: bool) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden_logs");
    let raw_input = match std::fs::read_to_string(dir.join(input_name)) {
        Ok(s) => s,
        Err(e) => panic!("failed to read {input_name}: {e}"),
    };
    let expected_json = match std::fs::read_to_string(dir.join(expected_name)) {
        Ok(s) => s,
        Err(e) => panic!("failed to read {expected_name}: {e}"),
    };
    let expectation: GoldenExpectation = match serde_json::from_str(&expected_json) {
        Ok(v) => v,
        Err(e) => panic!("invalid expectation JSON {expected_name}: {e}"),
    };

    let extractor = match logs_extractor() {
        Ok(e) => e,
        Err(e) => panic!("logs extractor: {e}"),
    };
    let options = LogOptions::default();
    let result = match extract_log_str(&extractor, &raw_input, options) {
        Ok(r) => r,
        Err(e) => panic!("extract {input_name}: {e}"),
    };
    let normalized = normalize_log_with(&raw_input, &options);

    let extracted_terms: Vec<&str> = result.terms.iter().map(|t| t.term.as_str()).collect();
    let extracted_normalized: Vec<&str> =
        result.terms.iter().map(|t| t.normalized.as_str()).collect();

    // 1. Recall: every item in expected_extracted is present (surface or canonical form).
    for want in &expectation.expected_extracted {
        let want_lower = want.to_ascii_lowercase();
        let found = extracted_terms
            .iter()
            .any(|&t| t == want.as_str() || t.eq_ignore_ascii_case(want))
            || extracted_normalized.iter().any(|&n| n == want_lower);
        assert!(
            found,
            "[{input_name}] missing expected term {want:?}\n  extracted: {extracted_terms:?}\n  normalized text:\n{}",
            normalized.text
        );
    }

    // 2. Zero-noise: zero items from expected_ignored appear in the output.
    for noise in &expectation.expected_ignored {
        let noise_lower = noise.to_ascii_lowercase();
        let is_id_fragment = noise.len() >= 10
            && noise.bytes().any(|b| b.is_ascii_digit())
            && noise.bytes().any(|b| b.is_ascii_alphabetic());
        let leaked = result.terms.iter().any(|t| {
            t.term == *noise
                || t.term.eq_ignore_ascii_case(noise)
                || t.normalized == noise_lower
                || (is_id_fragment && t.term.contains(noise.as_str()))
        });
        assert!(
            !leaked,
            "[{input_name}] noise item {noise:?} leaked into extracted terms: {extracted_terms:?}"
        );
    }

    // 3. Span integrity:
    //    a) Every raw-line span slices &raw_input to the exact surface text.
    //    b) Every normalized span slices &normalized.text to a valid char boundary.
    let mut total_raw_spans = 0usize;
    for term in &result.terms {
        assert_eq!(
            term.count,
            term.spans.len(),
            "[{input_name}] count mismatch for {term:?}"
        );
        for span in &term.spans {
            assert!(
                normalized.text.is_char_boundary(span.start)
                    && normalized.text.is_char_boundary(span.end),
                "[{input_name}] non-boundary normalized span {span:?} for {term:?}"
            );
            let slice = normalized
                .text
                .get(span.start..span.end)
                .unwrap_or_default();
            assert!(!slice.is_empty(), "[{input_name}] empty slice for {term:?}");
            assert_eq!(
                scratee_core::matchers::normalize_term(slice, term.kind),
                term.normalized,
                "[{input_name}] normalized span mismatch for {term:?}"
            );
        }
        for raw_span in &term.raw_spans {
            total_raw_spans += 1;
            assert!(
                raw_input.is_char_boundary(raw_span.start)
                    && raw_input.is_char_boundary(raw_span.end),
                "[{input_name}] non-boundary raw span {raw_span:?} for {term:?}"
            );
            assert_eq!(
                raw_input.get(raw_span.start..raw_span.end),
                Some(term.term.as_str()),
                "[{input_name}] raw span drift for {term:?}"
            );
        }
    }

    if expect_raw_spans {
        assert!(
            total_raw_spans > 0,
            "[{input_name}] expected raw-line spans to be emitted"
        );
    }
}

#[test]
fn golden_datadog_auth_service() {
    run_golden_fixture(
        "datadog_auth_service.ndjson",
        "datadog_auth_service.expected.json",
        false,
    );
}

#[test]
fn golden_k8s_worker_oom() {
    run_golden_fixture("k8s_worker_oom.log", "k8s_worker_oom.expected.json", true);
}

#[test]
fn golden_github_actions_rust() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden_logs/github_actions_rust.log");
    let raw = std::fs::read(&path).unwrap_or_default();
    assert!(
        raw.contains(&0x1b),
        "github_actions_rust.log must contain actual raw 0x1B ESC bytes"
    );
    run_golden_fixture(
        "github_actions_rust.log",
        "github_actions_rust.expected.json",
        true,
    );
}

#[test]
fn golden_nginx_edge_proxy() {
    run_golden_fixture(
        "nginx_edge_proxy.log",
        "nginx_edge_proxy.expected.json",
        true,
    );
}

#[test]
fn golden_multiline_panics() {
    run_golden_fixture(
        "multiline_panics.log",
        "multiline_panics.expected.json",
        true,
    );
}
