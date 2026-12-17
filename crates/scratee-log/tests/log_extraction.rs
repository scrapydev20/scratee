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

// ---- real-world formats: framing, failure windows, ranking -----------------------

fn rank_of(r: &LogExtractionResult, term: &str) -> usize {
    match r.terms.iter().position(|t| t.term == term) {
        Some(i) => i,
        None => panic!("{term} missing from {:?}", terms(r)),
    }
}

/// Modeled on OpenSSH `auth.log` (LogHub SSH_2k): the static host `LabSZ`
/// and the `sshd[pid]` wrapper are framing, not terms.
#[test]
fn openssh_syslog_framing_is_stripped() {
    let input = "\
Dec 24 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!
Dec 24 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186
Dec 24 06:55:46 LabSZ sshd[24200]: input_userauth_request: invalid user webmaster [preauth]
Dec 24 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): check pass; user unknown
Dec 24 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
Dec 24 07:51:15 LabSZ sshd[24324]: error: Received disconnect from 195.154.37.122: 3: com.jcraft.jsch.JSchException: Auth fail [preauth]
Dec 24 07:51:20 LabSZ sshd[24326]: Connection closed by 195.154.37.122 [preauth]
";
    for options in [LogOptions::default(), focus()] {
        let r = run(input, options);
        let found = terms(&r);
        for absent in ["LabSZ", "sshd", "POSSIBLE", "ATTEMPT", "jcraft", "jsch"] {
            assert!(!found.contains(&absent), "{absent} in {found:?}");
        }
        assert_eq!(
            r.terms.first().map(|t| t.term.as_str()),
            Some("JSchException")
        );
        assert_eq!(kind_of(&r, "JSchException"), Some(TermKind::ErrorCode));
        assert_eq!(r.terms[0].lines, vec![6]);
        assert_spans_valid(input, options, &r);
    }
    let log = normalize_log_with(input, &LogOptions::default());
    assert!(
        !log.text.contains("LabSZ") && !log.text.contains("sshd["),
        "{}",
        log.text
    );
}

/// Modeled on Linux syslog (LogHub Linux_2k): `sshd(pam_unix)` framing,
/// a benign kernel capability line, and a real `logrotate` failure.
#[test]
fn linux_syslog_framing_and_benign_init_lines() {
    let mut lines: Vec<String> = (0..12)
        .map(|i| {
            format!("Jul 27 14:41:{i:02} combo kernel: PCI: probing bus {i} with BIOS ACPI tables")
        })
        .collect();
    lines[2] =
        "Jul 27 14:41:57 combo kernel: Enabling unmasked SIMD FPU exception support... done."
            .to_owned();
    lines[9] = "Jan 05 04:06:20 combo logrotate: ALERT exited abnormally with [1]".to_owned();
    lines[11] =
        "Jan 04 15:16:01 combo sshd(pam_unix)[19939]: session opened for user root by (uid=0)"
            .to_owned();
    let input = lines.join("\n");

    let log = normalize_log_with(&input, &LogOptions::default());
    assert_eq!(log.failure_lines, vec![10], "only the logrotate line fails");
    for framing in [
        "combo",
        "kernel:",
        "sshd(",
        "pam_unix",
        "logrotate",
        "19939",
    ] {
        assert!(!log.text.contains(framing), "{framing} in {:?}", log.text);
    }

    let focused = run(&input, focus());
    // Lines 7..=12 around line 10; the SIMD line (3) opens no window.
    assert_eq!(
        normalize_log_with(&input, &focus()).source_lines,
        (7..=12).collect::<Vec<_>>()
    );
    assert_eq!(focused.processed_lines, 6);
    let found = terms(&focused);
    for absent in ["SIMD", "FPU", "pam_unix", "combo"] {
        assert!(!found.contains(&absent), "{absent} in {found:?}");
    }
    // The SIMD line still yields its acronyms when every line is kept.
    let all = run(&input, LogOptions::default());
    assert!(terms(&all).contains(&"SIMD"));
    assert_spans_valid(&input, focus(), &focused);
    assert_spans_valid(&input, LogOptions::default(), &all);
}

/// Modeled on a pipe-delimited Android app log (LogHub HealthApp_2k): a
/// single `ERR_DATA_INSERT` outranks routine identifiers that repeat in the
/// surrounding context.
#[test]
fn pipe_delimited_error_code_outranks_repeated_context() {
    let mut lines = vec![
        "20171223-22:19:58:381|HiH_HiHealthDataInsertStore|30002312|saveStatData() type =40004,statClient = 2",
        "20171223-22:19:58:406|HiH_HiHealthDataInsertStore|30002312|bulkSaveDetailHiHealthData() size = 4,totalTime = 30",
        "20171223-22:19:58:411|HiH_HiHealthBinder|30002312|insertHiHealthData() bulkSaveDetailHiHealthData fail errorCode = 4,errorMessage = ERR_DATA_INSERT",
        "20171223-22:19:58:411|HiH_HiHealthBinder|30002312|insertHiHealthData() end totalTime = 45",
    ];
    for _ in 0..5 {
        lines.push("20171223-22:19:58:428|HiH_HiSyncControl|30002312|initUserPrivacy the userPrivacy switch is open, start push user data!");
        lines.push("20171223-22:33:0:103|Step_LSC|30002312|processHandleBroadcastAction action:android.intent.action.TIME_TICK");
    }
    let input = lines.join("\n");
    for options in [LogOptions::default(), focus()] {
        let r = run(&input, options);
        let err = rank_of(&r, "ERR_DATA_INSERT");
        assert_eq!(err, 0, "{:?}", terms(&r));
        assert!(err < rank_of(&r, "initUserPrivacy"));
        assert!(err < rank_of(&r, "TIME_TICK"));
        assert_spans_valid(&input, options, &r);
    }
}

/// Modeled on Android logcat (LogHub Android_2k): component tags are
/// framing, `E` severity and `crashed service` open failure windows, and a
/// single `ClassCastException` outranks `oldVal`/`newVal` noise.
#[test]
fn android_logcat_failures_and_ranking() {
    let status = "03-17 16:13:47.736  2227  2227 I PhoneStatusBar: setSystemUiVisibility vis=0 mask=1 oldVal=40000500 newVal=40000500 diff=0";
    let mut lines = vec![status; 30];
    lines[3] = "03-17 16:13:45.466  1702 17632 W ActivityManager: java.lang.ClassCastException: android.os.BinderProxy cannot be cast to com.android.server.am.ActivityRecord$Token";
    lines[15] = "03-17 16:13:46.764  2227  2794 E KeyguardUpdateMonitor: isSimPinSecure mSimDatas is null or empty";
    lines[25] = "03-17 16:15:19.993  1702  2644 W ActivityManager: Scheduling restart of crashed service com.tencent.mobileqq/cooperation.qzone.QzoneWebPluginProxyService in 1000ms";
    let input = lines.join("\n");

    let log = normalize_log_with(&input, &LogOptions::default());
    assert_eq!(log.failure_lines, vec![4, 16, 26]);
    for tag in [
        "PhoneStatusBar",
        "ActivityManager",
        "KeyguardUpdateMonitor",
        "2227",
    ] {
        assert!(!log.text.contains(tag), "{tag} in {:?}", log.text);
    }

    let focused_log = normalize_log_with(&input, &focus());
    let expected: Vec<usize> = (1..=7).chain(13..=19).chain(23..=29).collect();
    assert_eq!(focused_log.source_lines, expected);

    for options in [LogOptions::default(), focus()] {
        let r = run(&input, options);
        let found = terms(&r);
        for tag in ["PhoneStatusBar", "ActivityManager", "KeyguardUpdateMonitor"] {
            assert!(!found.contains(&tag), "{tag} in {found:?}");
        }
        let cce = rank_of(&r, "ClassCastException");
        assert_eq!(cce, 0, "{found:?}");
        assert!(cce < rank_of(&r, "oldVal") && cce < rank_of(&r, "newVal"));
        assert!(found.contains(&"isSimPinSecure"), "E line kept: {found:?}");
        assert_spans_valid(&input, options, &r);
    }
}

#[test]
fn identifiers_on_most_lines_are_penalized() {
    let mut lines: Vec<String> = (0..25)
        .map(|i| format!("worker_pool tick {i} queue_depth_{i}"))
        .collect();
    lines[24] = "worker_pool tick done, then cache_miss_total spiked".to_owned();
    let input = lines.join("\n");
    let r = run(&input, LogOptions::default());
    // `worker_pool` is on every line (25 > 80% of 25), so despite its count
    // it ranks below a single-occurrence identifier.
    assert!(rank_of(&r, "worker_pool") > rank_of(&r, "cache_miss_total"));
    assert!(rank_of(&r, "worker_pool") > rank_of(&r, "queue_depth_3"));
    // Below 20 processed lines the penalty does not apply.
    let short: String = lines[..10].join("\n");
    let r = run(&short, LogOptions::default());
    assert_eq!(rank_of(&r, "worker_pool"), 0);
}

#[test]
fn reranking_keeps_scores_bounded_and_top_k_after_sort() {
    let r = run(CI_LOG, LogOptions::default());
    assert!(r.terms.iter().all(|t| (0.0..=1.0).contains(&t.score)));
    assert!(r.terms.windows(2).all(|w| w[0].score >= w[1].score));
    let top = run(
        CI_LOG,
        LogOptions {
            focus_failures: false,
            top_k: Some(3),
        },
    );
    assert_eq!(top.terms, r.terms[..3]);
    assert_eq!(top.metadata_tags, r.metadata_tags[..3]);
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
        "Dec 24 06:55:46 LabSZ sshd[24200]:",
        "03-17 16:13:46.764  2227  2794 E Tag:",
        " E ",
        "exception support... done.",
        "oom",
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
