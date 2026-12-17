//! Integration tests: realistic CI/CD and platform logs through the full
//! normalize + extract pipeline with the embedded `logs` profile.

use scratee_core::{Extractor, TermKind};
use scratee_log::{
    LogExtractionResult, LogOptions, extract_log_bytes, extract_log_str, logs_extractor,
    normalize_log_with,
};

const CI_LOG: &str = include_str!("fixtures/ci-failure.log");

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

fn focus() -> LogOptions {
    LogOptions {
        focus_failures: true,
        top_k: None,
    }
}

fn terms(r: &LogExtractionResult) -> Vec<&str> {
    r.terms.iter().map(|t| t.term.as_str()).collect()
}

fn kind_of(r: &LogExtractionResult, term: &str) -> Option<TermKind> {
    r.terms.iter().find(|t| t.term == term).map(|t| t.kind)
}

/// Every span slices the normalized text to the term, on `char` boundaries,
/// and every line number is a real input line.
fn assert_spans_valid(input: &str, options: LogOptions, r: &LogExtractionResult) {
    let log = normalize_log_with(input, &options);
    assert_eq!(r.normalized_bytes, log.text.len());
    for t in &r.terms {
        assert_eq!(t.count, t.spans.len());
        assert!(!t.lines.is_empty(), "{t:?}");
        assert!(t.lines.windows(2).all(|w| w[0] < w[1]));
        assert!(
            t.lines.iter().all(|&l| (1..=r.total_lines).contains(&l)),
            "{t:?}"
        );
        for s in &t.spans {
            assert!(log.text.is_char_boundary(s.start) && log.text.is_char_boundary(s.end));
            let slice = log.text.get(s.start..s.end).unwrap_or_default();
            assert_eq!(slice.to_ascii_lowercase(), t.normalized, "{input:?}");
            assert!(t.lines.contains(&log.source_line(s.start).unwrap_or(0)));
        }
    }
}

// ---- 1. ANSI stripping -------------------------------------------------------

#[test]
fn ansi_colored_jenkins_and_vercel_lines_extract_cleanly() {
    let input = "\u{1b}[31mERR_CONNECTION_RESET\u{1b}[0m\n\
                 [2026-12-13T17:52:01.123Z] \u{1b}[1m\u{1b}[31mError:\u{1b}[39m\u{1b}[22m connect \u{1b}[33mECONNREFUSED\u{1b}[39m 127.0.0.1:5432\n\
                 \u{1b}]8;;https://ci.example/job/42\u{1b}\\#42\u{1b}]8;;\u{1b}\\ \u{1b}[2K\u{1b}[1G\u{1b}[91m✖\u{1b}[0m TS2322\n";
    let r = run(input, LogOptions::default());
    assert!(r.ansi_stripped);
    assert_eq!(
        terms(&r),
        vec!["ECONNREFUSED", "ERR_CONNECTION_RESET", "TS2322"]
    );
    let log = normalize_log_with(input, &LogOptions::default());
    assert!(!log.text.contains('\u{1b}'));
    assert!(log.text.starts_with("ERR_CONNECTION_RESET\n"));
    let reset = &r.terms[1];
    assert_eq!(reset.spans[0].start, 0);
    assert_eq!(reset.spans[0].end, "ERR_CONNECTION_RESET".len());
    assert_eq!(reset.lines, vec![1]);
    assert_spans_valid(input, LogOptions::default(), &r);
}

// ---- 2. NDJSON unwrapping ------------------------------------------------------

#[test]
fn splunk_and_cloudflare_ndjson_payloads_are_unwrapped() {
    let input = concat!(
        r#"{"_time":"2026-12-13T17:52:01.000+00:00","host":"web-1","trace_id":"trace_abc_123","edge_location":"SJC","level":"ERROR","message":"payment failed: ERR_CONNECTION_RESET","stack":"java.net.SocketException: Connection reset\n\tat com.acme.PayClient.send(PayClient.java:41)"}"#,
        "\n",
        r#"{"outcome":"exception","scriptName":"edge_router","exceptions":[{"name":"TypeError","message":"Cannot read properties of undefined","timestamp":1765648392441}],"logs":[{"message":["upstream ETIMEDOUT"],"level":"error","timestamp":1765648392440}],"event":{"request":{"url":"https://shop.example/api","method":"POST","cf":{"colo":"SJC"}}},"rayId":"8f2c1a9b3d4e5f60-SJC"}"#,
        "\n",
        r#"{"log":"\u001b[31mOOMKilled\u001b[0m container exited (SIGKILL)\n","stream":"stderr","time":"2026-12-13T17:52:03.1Z"}"#,
        "\n"
    );
    let r = run(input, LogOptions::default());
    assert_eq!(r.json_lines_detected, 3);
    assert!(r.ansi_stripped);
    for (term, kind) in [
        ("ERR_CONNECTION_RESET", TermKind::ErrorCode),
        ("SocketException", TermKind::ErrorCode),
        ("PayClient", TermKind::Identifier),
        ("TypeError", TermKind::ErrorCode),
        ("ETIMEDOUT", TermKind::ErrorCode),
        ("OOMKilled", TermKind::ErrorCode),
        ("SIGKILL", TermKind::ErrorCode),
    ] {
        assert_eq!(kind_of(&r, term), Some(kind), "{term}: {:?}", terms(&r));
    }
    // JSON keys and non-payload values never surface.
    for absent in [
        "trace_id",
        "trace_abc_123",
        "edge_location",
        "scriptName",
        "edge_router",
        "rayId",
        "SJC",
        "stderr",
    ] {
        assert!(
            r.terms.iter().all(|t| t.term != absent),
            "{absent} leaked: {:?}",
            terms(&r)
        );
    }
    let log = normalize_log_with(input, &LogOptions::default());
    for key in ["\"trace_id\"", "edge_location", "\"_time\"", "colo"] {
        assert!(!log.text.contains(key), "{key} in {:?}", log.text);
    }
    // The stack's second line maps back to input line 1.
    let pay = r.terms.iter().find(|t| t.term == "PayClient");
    assert_eq!(pay.map(|t| t.lines.clone()), Some(vec![1]));
    assert_spans_valid(input, LogOptions::default(), &r);
}

// ---- 3. Noise filtering --------------------------------------------------------

#[test]
fn timestamps_uuids_urls_hashes_and_boilerplate_are_excluded() {
    let input = "\
2026-12-13T17:52:01.123Z INFO GET /api/health 200 OK
2026-12-13 17:52:02 WARN POST https://api.example.com/v1/ERR_FAKE_URL_CODE?id=E0999 UTC
Dec 13 17:52:03 host DEBUG request 123e4567-e89b-12d3-a456-426614174000 done
13/Dec/2026:17:52:04 +0000 TRACE commit 3f2a1b9c4d5e6f708192a3b4c5d6e7f809a1b2c3 BUILD PASS
[17:52:05] STEP START END LINE STDOUT STDERR HTTP HTTPS PUT DELETE PATCH HEAD OPTIONS EOF NULL TRUE FALSE FATAL LOG GMT DONE FAIL WARNING ERROR ERR
ray 8f2c1a9b3d4e5f60-SJC chunk main.9f8e7d6c.js
2026-12-13T17:52:06Z ERROR real failure ECONNREFUSED
";
    let r = run(input, LogOptions::default());
    assert_eq!(terms(&r), vec!["ECONNREFUSED"], "{:?}", r.terms);
    assert_spans_valid(input, LogOptions::default(), &r);

    let log = normalize_log_with(input, &LogOptions::default());
    for noise in [
        "2026-12-13",
        "17:52",
        "123e4567",
        "3f2a1b9c",
        "https://",
        "ERR_FAKE_URL_CODE",
        "8f2c1a9b3d4e5f60",
        "9f8e7d6c",
    ] {
        assert!(!log.text.contains(noise), "{noise} in {:?}", log.text);
    }
}

// ---- 4. Failure windowing -------------------------------------------------------

#[test]
fn focus_failures_drops_info_noise_and_keeps_context() {
    let mut lines: Vec<String> = (1..=600)
        .map(|i| format!("2026-12-13T17:52:01Z INFO worker heartbeat RAG_{i} ok"))
        .collect();
    lines[199] = "2026-12-13T17:55:00Z ERROR upstream ECONNREFUSED".to_owned();
    lines[449] = "Traceback (most recent call last):".to_owned();
    lines[450] = "  File \"/app/worker.py\", line 9, in run_job".to_owned();
    lines[451] = "TimeoutError: job exceeded 30s".to_owned();
    let input = lines.join("\n");

    let all = run(&input, LogOptions::default());
    let focused = run(&input, focus());
    assert_eq!(all.total_lines, 600);
    assert_eq!(all.processed_lines, 600);
    assert_eq!(focused.total_lines, 600);
    // 197..=203 around line 200, and 447..=455 around lines 450 and 452.
    assert_eq!(focused.processed_lines, 7 + 9);
    assert!(focused.normalized_bytes * 20 < all.normalized_bytes);

    let log = normalize_log_with(&input, &focus());
    let expected: Vec<usize> = (197..=203).chain(447..=455).collect();
    assert_eq!(log.source_lines, expected);

    for (term, lines) in [
        ("ECONNREFUSED", vec![200]),
        ("TimeoutError", vec![452]),
        ("run_job", vec![451]),
    ] {
        let t = focused.terms.iter().find(|t| t.term == term);
        assert_eq!(t.map(|t| t.lines.clone()), Some(lines), "{term}");
    }
    // Context lines are kept, but far-away INFO lines are not.
    assert!(focused.terms.iter().any(|t| t.term == "RAG_197"));
    assert!(focused.terms.iter().all(|t| t.term != "RAG_196"));
    assert!(focused.terms.iter().all(|t| t.term != "RAG_1"));
    assert_eq!(focused.terms.len(), 3 + 6 + 6);
    assert_spans_valid(&input, focus(), &focused);
}

// ---- 5. UTF-8 safety and determinism ----------------------------------------------

#[test]
fn multibyte_characters_before_error_tokens_keep_exact_spans() {
    let input = "→ ✖ — ERR_CONNECTION_RESET\n✖✖✖ 日本語 → SIGSEGV — café\n{\"message\":\"— → ✖ TS2322 ü\"}\n";
    let r = run(input, LogOptions::default());
    assert_eq!(terms(&r), vec!["ERR_CONNECTION_RESET", "SIGSEGV", "TS2322"]);
    let log = normalize_log_with(input, &LogOptions::default());
    let reset = &r.terms[0];
    let at = log.text.find("ERR_CONNECTION_RESET").unwrap_or(usize::MAX);
    assert_eq!(reset.spans[0].start, at);
    assert_eq!(
        &log.text[reset.spans[0].start..reset.spans[0].end],
        "ERR_CONNECTION_RESET"
    );
    assert_eq!(r.terms[1].lines, vec![2]);
    assert_eq!(r.terms[2].lines, vec![3]);
    assert_spans_valid(input, LogOptions::default(), &r);
}

#[test]
fn repeated_runs_produce_identical_json() {
    for options in [LogOptions::default(), focus()] {
        let a = run(CI_LOG, options);
        let b = run(CI_LOG, options);
        assert_eq!(a, b);
        let ja = serde_json::to_string(&a).unwrap_or_default();
        let jb = serde_json::to_string(&b).unwrap_or_default();
        assert!(!ja.is_empty());
        assert_eq!(ja, jb);
    }
}

// ---- fixture ---------------------------------------------------------------------

#[test]
fn ci_fixture_extracts_expected_signals() {
    let r = run(CI_LOG, LogOptions::default());
    assert_eq!(r.profile, "logs");
    assert_eq!(r.total_lines, 20);
    assert_eq!(r.json_lines_detected, 2);
    assert!(r.ansi_stripped);
    assert_eq!(r.input_bytes, CI_LOG.len());
    for (term, kind) in [
        ("ERR_CONNECTION_RESET", TermKind::ErrorCode),
        ("ECONNREFUSED", TermKind::ErrorCode),
        ("ETIMEDOUT", TermKind::ErrorCode),
        ("OOMKilled", TermKind::ErrorCode),
        ("SIGKILL", TermKind::ErrorCode),
        ("CrashLoopBackOff", TermKind::ErrorCode),
        ("TS2322", TermKind::ErrorCode),
        ("TypeError", TermKind::ErrorCode),
        ("NullPointerException", TermKind::ErrorCode),
        ("CVE-2026-18421", TermKind::CveId),
        ("CWE-79", TermKind::CveId),
        ("InvoiceService", TermKind::Identifier),
        ("getPaymentIntent", TermKind::Identifier),
    ] {
        assert_eq!(kind_of(&r, term), Some(kind), "{term}: {:?}", terms(&r));
    }
    assert_eq!(r.metadata_tags.len(), r.terms.len());
    assert_spans_valid(CI_LOG, LogOptions::default(), &r);

    // The fixture is mostly failures, so focusing keeps nearly everything.
    let focused = run(CI_LOG, focus());
    assert!(focused.processed_lines <= r.total_lines);
    assert!(focused.terms.iter().any(|t| t.term == "TS2322"));
}

#[test]
fn bytes_api_matches_str_api_on_valid_utf8() {
    let from_str = run(CI_LOG, LogOptions::default());
    let from_bytes = match extract_log_bytes(&extractor(), CI_LOG.as_bytes(), LogOptions::default())
    {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(from_str, from_bytes);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_api_reads_logs_and_reports_clean_errors() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ci-failure.log");
    let r = match scratee_log::extract_log_file(&extractor(), &path, LogOptions::default()) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(r, run(CI_LOG, LogOptions::default()));

    let missing = path.with_file_name("secret-name-missing.log");
    let err = scratee_log::extract_log_file(&extractor(), &missing, LogOptions::default())
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.starts_with("cannot read log file"), "{err}");
    assert!(!err.contains("secret-name"), "{err}");
}

// ---- generated input ------------------------------------------------------------

/// Tiny deterministic PRNG (no extra dependencies).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap_or(0)
    }
}

#[test]
fn invariants_hold_on_generated_logs() {
    const PIECES: &[&str] = &[
        " ",
        "\n",
        "\r\n",
        "\r",
        "\t",
        "\u{1b}[31m",
        "\u{1b}[0m",
        "\u{1b}]8;;x\u{7}",
        "\u{1b}",
        "[31m",
        "\u{0}",
        "{\"message\":\"",
        "\"}",
        "{\"stack\":\"a\\nb\"}",
        "\\u001b[1m",
        "2026-12-13T17:52:01.1Z",
        "Dec 13 17:52:01",
        "123e4567-e89b-12d3-a456-426614174000",
        "3f2a1b9c4d",
        "https://x.dev/a",
        "ERR_CONNECTION_RESET",
        "ECONNREFUSED",
        "SIGKILL",
        "OOMKilled",
        "TS2322",
        "TypeError",
        "java.lang.NullPointerException",
        "pkg.method()",
        "CVE-2026-18421",
        "state_root",
        "INFO",
        "ERROR",
        "error",
        "→",
        "—",
        "✖",
        "日本",
        "é",
        "#",
        "`",
        "```",
        "<!--",
        "[x]:",
        ".",
        ":",
        "(",
        ")",
    ];
    let e = extractor();
    let mut rng = Lcg(0x10_6e_ed);
    for round in 0..1_500 {
        let len = rng.next() % 40;
        let input: String = (0..len)
            .map(|_| PIECES[rng.next() % PIECES.len()])
            .collect();
        let options = LogOptions {
            focus_failures: round % 2 == 1,
            top_k: None,
        };
        let r = match extract_log_str(&e, &input, options) {
            Ok(r) => r,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(
            r,
            extract_log_str(&e, &input, options).unwrap_or_else(|err| panic!("{err}"))
        );
        assert_eq!(r.input_bytes, input.len());
        assert!(r.processed_lines <= r.total_lines);
        assert!(r.terms.iter().all(|t| (0.0..=1.0).contains(&t.score)));
        assert_spans_valid(&input, options, &r);
        let log = normalize_log_with(&input, &options);
        assert!(!log.text.contains('\u{1b}'), "{input:?}");
    }
}
