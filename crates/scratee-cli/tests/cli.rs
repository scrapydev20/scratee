//! End-to-end tests for the `scratee` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const SAMPLE: &str = "./fixtures/sample-doc.md";

/// Runs `scratee <args>` from the workspace root.
fn scratee(args: &[&str]) -> Output {
    match Command::new(env!("CARGO_BIN_EXE_scratee"))
        .args(args)
        .current_dir(WORKSPACE)
        .output()
    {
        Ok(out) => out,
        Err(e) => panic!("failed to run scratee: {e}"),
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json(out: &Output) -> Value {
    assert!(out.status.success(), "scratee failed: {}", stderr(out));
    match serde_json::from_slice(&out.stdout) {
        Ok(v) => v,
        Err(e) => panic!("invalid JSON ({e}): {}", stdout(out)),
    }
}

/// A fresh scratch directory under Cargo's per-target temp dir.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    if let Err(e) = fs::create_dir_all(&dir) {
        panic!("create {}: {e}", dir.display());
    }
    dir
}

fn write(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(path, contents) {
        panic!("write {}: {e}", path.display());
    }
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap_or_default()
}

fn doc_paths(v: &Value) -> Vec<String> {
    v["documents"]
        .as_array()
        .map(|docs| {
            docs.iter()
                .map(|d| d["path"].as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn extract_single_file_matches_spec_schema() {
    let out = scratee(&["extract", SAMPLE]);
    let v = json(&out);

    let keys: Vec<&str> = v
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        vec!["documents", "engine_version", "files_processed", "profile"]
    );
    assert_eq!(v["engine_version"], "0.1.0");
    assert_eq!(v["profile"], "default-tech");
    assert_eq!(v["files_processed"], 1);

    let doc = &v["documents"][0];
    assert_eq!(doc["path"], "fixtures/sample-doc.md");
    let raw = fs::read_to_string(Path::new(WORKSPACE).join(SAMPLE)).unwrap_or_default();
    assert_eq!(doc["input_bytes"].as_u64(), u64::try_from(raw.len()).ok());

    let terms = doc["terms"].as_array().cloned().unwrap_or_default();
    assert_eq!(terms.len(), 22);
    assert_eq!(terms[0]["term"], "RAG");
    assert_eq!(terms[0]["kind"], "acronym");
    assert_eq!(doc["metadata_tags"][0], "rag");
}

#[test]
fn every_span_in_cli_output_slices_the_file() {
    let v = json(&scratee(&["extract", SAMPLE]));
    let raw = fs::read_to_string(Path::new(WORKSPACE).join(SAMPLE)).unwrap_or_default();
    let terms = v["documents"][0]["terms"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!terms.is_empty());
    for t in &terms {
        let normalized = t["normalized"].as_str().unwrap_or_default();
        for s in t["spans"].as_array().cloned().unwrap_or_default() {
            let start = usize::try_from(s["start"].as_u64().unwrap_or(0)).unwrap_or(0);
            let end = usize::try_from(s["end"].as_u64().unwrap_or(0)).unwrap_or(0);
            let slice = raw.get(start..end);
            assert!(
                slice.is_some(),
                "span {start}..{end} not on a char boundary"
            );
            assert_eq!(slice.unwrap_or_default().to_ascii_lowercase(), normalized);
        }
    }
}

#[test]
fn output_is_byte_identical_across_runs() {
    let a = scratee(&["extract", SAMPLE]);
    let b = scratee(&["extract", SAMPLE]);
    assert!(a.status.success());
    assert_eq!(a.stdout, b.stdout);
}

#[test]
fn compact_by_default_and_pretty_on_request() {
    let compact = scratee(&["extract", SAMPLE]);
    let pretty = scratee(&["extract", SAMPLE, "--pretty"]);
    assert_eq!(stdout(&compact).trim_end().lines().count(), 1);
    assert!(stdout(&pretty).lines().count() > 20);
    assert_eq!(json(&compact), json(&pretty));
}

#[test]
fn top_k_limits_terms_and_tags() {
    let v = json(&scratee(&["extract", SAMPLE, "--top-k", "3"]));
    let doc = &v["documents"][0];
    let terms: Vec<&str> = doc["terms"]
        .as_array()
        .map(|a| a.iter().filter_map(|t| t["term"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(terms, vec!["RAG", "max_retry_count", "CVE-2026-18421"]);
    assert_eq!(
        doc["metadata_tags"],
        serde_json::json!(["rag", "max_retry_count", "cve-2026-18421"])
    );

    let v = json(&scratee(&["extract", SAMPLE, "--top-k", "0"]));
    assert_eq!(v["documents"][0]["terms"], serde_json::json!([]));
}

#[test]
fn directory_walk_is_recursive_filtered_and_sorted() {
    let dir = scratch("walk");
    // Full-path byte order: "Z.md" < "a.md" < "a/x.md" < "b.md" < "sub/c.mdx".
    // (A per-directory sort would put "a/x.md" before "a.md".)
    for name in ["b.md", "a.md", "Z.md", "a/x.md", "sub/c.mdx"] {
        write(&dir.join(name), b"Use `parseFlow()` with RAG.\n");
    }
    write(&dir.join("sub/skip.txt"), b"RAG");
    write(&dir.join("notes.markdown"), b"RAG");

    let v = json(&scratee(&["extract", arg(&dir)]));
    let root = arg(&dir).replace('\\', "/");
    let expected: Vec<String> = ["Z.md", "a.md", "a/x.md", "b.md", "sub/c.mdx"]
        .iter()
        .map(|rel| format!("{root}/{rel}"))
        .collect();
    assert_eq!(v["files_processed"], 5);
    assert_eq!(doc_paths(&v), expected);
}

#[test]
fn relative_directory_paths_are_normalized() {
    let v = json(&scratee(&["extract", "./fixtures/"]));
    assert_eq!(doc_paths(&v), vec!["fixtures/sample-doc.md"]);
    let v = json(&scratee(&["extract", "fixtures"]));
    assert_eq!(doc_paths(&v), vec!["fixtures/sample-doc.md"]);
}

#[test]
fn empty_directory_succeeds_with_no_documents() {
    let dir = scratch("empty");
    let v = json(&scratee(&["extract", arg(&dir)]));
    assert_eq!(v["files_processed"], 0);
    assert_eq!(v["documents"], serde_json::json!([]));
}

#[test]
fn jsonl_emits_one_self_contained_object_per_document() {
    let dir = scratch("jsonl");
    write(&dir.join("one.md"), b"# RAG\n");
    write(&dir.join("two.md"), "`E0382` café\n".as_bytes());

    let out = scratee(&["extract", arg(&dir), "--jsonl"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    for (line, name, term) in [(lines[0], "one.md", "RAG"), (lines[1], "two.md", "E0382")] {
        let v: Value = serde_json::from_str(line).unwrap_or_default();
        assert_eq!(v["engine_version"], "0.1.0");
        assert_eq!(v["profile"], "default-tech");
        assert!(v["path"].as_str().unwrap_or_default().ends_with(name));
        assert_eq!(v["terms"][0]["term"], term);
        assert!(v.get("input_bytes").is_some());
        assert!(v.get("metadata_tags").is_some());
    }
}

#[test]
fn custom_profile_is_used() {
    let dir = scratch("profile");
    let source = fs::read_to_string(
        Path::new(WORKSPACE).join("crates/scratee-core/profiles/default-tech.toml"),
    )
    .unwrap_or_default()
    .replacen("name = \"default-tech\"", "name = \"custom\"", 1)
    .replacen("\"THE\", ", "\"THE\", \"RAG\", ", 1);
    let profile = dir.join("custom.toml");
    write(&profile, source.as_bytes());

    let v = json(&scratee(&["extract", SAMPLE, "--profile", arg(&profile)]));
    assert_eq!(v["profile"], "custom");
    let terms = v["documents"][0]["terms"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        terms.iter().all(|t| t["term"] != "RAG"),
        "RAG is now a stopword"
    );
}

#[test]
fn missing_path_fails_cleanly() {
    let out = scratee(&["extract", "no/such/dir"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert!(err.starts_with("error: cannot access no/such/dir"), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
}

#[test]
fn invalid_profile_fails_cleanly() {
    let dir = scratch("bad-profile");
    let profile = dir.join("bad.toml");
    write(&profile, b"name = \"x\"\nbogus = 1\n");
    let out = scratee(&["extract", SAMPLE, "--profile", arg(&profile)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert!(err.starts_with("error: failed to load profile"), "{err}");
    assert!(err.contains("invalid profile"), "{err}");

    let out = scratee(&["extract", SAMPLE, "--profile", "no-such.toml"]);
    assert!(!out.status.success());
    assert!(stderr(&out).starts_with("error: cannot read profile no-such.toml"));
}

#[test]
fn non_utf8_file_fails_cleanly() {
    let dir = scratch("non-utf8");
    write(&dir.join("bad.md"), &[b'R', b'A', b'G', b' ', 0xff, 0xfe]);
    let out = scratee(&["extract", arg(&dir)]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.starts_with("error: cannot read "), "{err}");
    assert!(err.contains("bad.md"), "{err}");
}

#[test]
fn pretty_and_jsonl_conflict() {
    let out = scratee(&["extract", SAMPLE, "--pretty", "--jsonl"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("cannot be used with"));
}

#[test]
fn invalid_top_k_is_rejected() {
    let out = scratee(&["extract", SAMPLE, "--top-k", "-1"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

// PDF support (`scratee-pdf`). Fixtures are generated in code.

fn pdf(result: scratee_pdf::fixtures::FixtureResult) -> Vec<u8> {
    match result {
        Ok(bytes) => bytes,
        Err(e) => panic!("fixture build failed: {e}"),
    }
}

const PDF_PAGES: [&str; 2] = [
    "Patch CVE-2026-\n18421 before release.\nThe RAG pipeline ranks with BM25.",
    "café → ERR_CONNECTION_RESET in `retryWithBackoff()` and CVE-2026-18421.",
];

#[test]
fn extract_single_pdf_reports_pages_and_summary() {
    let dir = scratch("pdf-single");
    let bytes = pdf(scratee_pdf::fixtures::unicode_text_pdf(&PDF_PAGES));
    let file = dir.join("report.pdf");
    write(&file, &bytes);

    let v = json(&scratee(&["extract", arg(&file)]));
    assert_eq!(v["files_processed"], 1);
    let doc = &v["documents"][0];
    assert_eq!(doc["format"], "pdf");
    assert!(
        doc["path"]
            .as_str()
            .unwrap_or_default()
            .ends_with("report.pdf")
    );
    assert_eq!(doc["total_pages"], 2);
    assert_eq!(doc["pages_with_text"], 2);
    assert_eq!(doc["is_likely_scanned"], false);
    assert_eq!(doc["warnings"], serde_json::json!([]));

    let cve = doc["terms"]
        .as_array()
        .and_then(|terms| terms.iter().find(|t| t["term"] == "CVE-2026-18421"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(cve["kind"], "cve_id");
    assert_eq!(cve["count"], 2);
    assert_eq!(cve["pages"], serde_json::json!([1, 2]));

    // Every page span slices that page's normalized text.
    let texts = match scratee_pdf::read_pdf_text(&bytes, &scratee_pdf::PdfOptions::default()) {
        Ok(t) => t,
        Err(e) => panic!("{e}"),
    };
    let pages = doc["pages"].as_array().cloned().unwrap_or_default();
    assert_eq!(pages.len(), 2);
    let mut spans_checked = 0;
    for (i, page) in pages.iter().enumerate() {
        assert_eq!(page["page_number"].as_u64(), u64::try_from(i + 1).ok());
        let text = &texts[i];
        assert_eq!(page["input_bytes"].as_u64(), u64::try_from(text.len()).ok());
        for t in page["terms"].as_array().cloned().unwrap_or_default() {
            let normalized = t["normalized"].as_str().unwrap_or_default();
            for s in t["spans"].as_array().cloned().unwrap_or_default() {
                let start = usize::try_from(s["start"].as_u64().unwrap_or(0)).unwrap_or(0);
                let end = usize::try_from(s["end"].as_u64().unwrap_or(0)).unwrap_or(0);
                let slice = text.get(start..end).unwrap_or_default();
                assert_eq!(slice.to_ascii_lowercase(), normalized);
                spans_checked += 1;
            }
        }
    }
    assert!(spans_checked >= 6, "{spans_checked}");
}

#[test]
fn pdf_output_is_byte_identical_across_runs() {
    let dir = scratch("pdf-determinism");
    let file = dir.join("a.pdf");
    write(
        &file,
        &pdf(scratee_pdf::fixtures::text_pdf(&PDF_PAGES[..1])),
    );
    let a = scratee(&["extract", arg(&file)]);
    let b = scratee(&["extract", arg(&file)]);
    assert!(a.status.success(), "{}", stderr(&a));
    assert_eq!(a.stdout, b.stdout);
}

#[test]
fn directory_walk_includes_pdfs_in_sorted_order() {
    let dir = scratch("pdf-walk");
    let page = pdf(scratee_pdf::fixtures::text_pdf(&["Use RAG and E0382."]));
    for name in ["b.md", "a.pdf", "Z.PDF", "a/x.pdf", "sub/c.mdx"] {
        if name.to_ascii_lowercase().ends_with(".pdf") {
            write(&dir.join(name), &page);
        } else {
            write(&dir.join(name), b"Use `parseFlow()` with RAG.\n");
        }
    }
    write(&dir.join("notes.txt"), b"RAG");
    write(&dir.join("scan.pdf.bak"), &page);

    let v = json(&scratee(&["extract", arg(&dir)]));
    let root = arg(&dir).replace('\\', "/");
    let expected: Vec<String> = ["Z.PDF", "a.pdf", "a/x.pdf", "b.md", "sub/c.mdx"]
        .iter()
        .map(|rel| format!("{root}/{rel}"))
        .collect();
    assert_eq!(v["files_processed"], 5);
    assert_eq!(doc_paths(&v), expected);

    let docs = v["documents"].as_array().cloned().unwrap_or_default();
    for doc in &docs {
        let path = doc["path"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if path.ends_with(".pdf") {
            assert_eq!(doc["format"], "pdf", "{path}");
            assert!(doc["pages"].is_array(), "{path}");
        } else {
            // Markdown documents keep the v1 schema exactly.
            let mut keys: Vec<&str> = doc
                .as_object()
                .map(|o| o.keys().map(String::as_str).collect())
                .unwrap_or_default();
            keys.sort_unstable();
            assert_eq!(keys, vec!["input_bytes", "metadata_tags", "path", "terms"]);
        }
    }
}

#[test]
fn scanned_pdf_succeeds_with_warning_and_no_terms() {
    let dir = scratch("pdf-scanned");
    let file = dir.join("scan.pdf");
    write(&file, &pdf(scratee_pdf::fixtures::image_only_pdf(2)));
    let v = json(&scratee(&["extract", arg(&file)]));
    let doc = &v["documents"][0];
    assert_eq!(doc["is_likely_scanned"], true);
    assert_eq!(doc["total_pages"], 2);
    assert_eq!(doc["pages_with_text"], 0);
    assert_eq!(doc["terms"], serde_json::json!([]));
    assert_eq!(doc["warnings"][0], scratee_pdf::SCANNED_WARNING);
}

#[test]
fn pdf_top_k_and_jsonl() {
    let dir = scratch("pdf-jsonl");
    write(
        &dir.join("doc.pdf"),
        &pdf(scratee_pdf::fixtures::unicode_text_pdf(&PDF_PAGES)),
    );
    write(&dir.join("notes.md"), b"# RAG\n");

    let out = scratee(&["extract", arg(&dir), "--jsonl", "--top-k", "1"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_default())
        .collect();
    assert_eq!(lines.len(), 2);
    let pdf_line = &lines[0];
    assert_eq!(pdf_line["engine_version"], "0.1.0");
    assert_eq!(pdf_line["profile"], "default-tech");
    assert_eq!(pdf_line["format"], "pdf");
    assert_eq!(pdf_line["terms"].as_array().map(Vec::len), Some(1));
    assert_eq!(pdf_line["metadata_tags"].as_array().map(Vec::len), Some(1));
    for page in pdf_line["pages"].as_array().cloned().unwrap_or_default() {
        assert_eq!(page["terms"].as_array().map(Vec::len), Some(1));
    }
    assert_eq!(lines[1]["terms"][0]["term"], "RAG");
}

#[test]
fn encrypted_pdf_fails_cleanly() {
    let dir = scratch("pdf-encrypted");
    let file = dir.join("locked.pdf");
    write(
        &file,
        &pdf(scratee_pdf::fixtures::encrypted_pdf(
            &PDF_PAGES,
            "user-secret",
        )),
    );
    let out = scratee(&["extract", arg(&file)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert!(err.starts_with("error: cannot extract "), "{err}");
    assert!(err.contains("locked.pdf"), "{err}");
    assert!(err.contains("password-protected"), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
}

#[test]
fn invalid_pdf_fails_cleanly() {
    let dir = scratch("pdf-invalid");
    write(&dir.join("fake.pdf"), b"# Not a PDF\nRAG\n");
    let out = scratee(&["extract", arg(&dir)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert!(err.contains("fake.pdf"), "{err}");
    assert!(err.contains("invalid PDF"), "{err}");
}

// ---- logs -------------------------------------------------------------------

const CI_LOG: &str = "2026-12-13T17:52:01.123Z \u{1b}[36mINFO\u{1b}[0m GET /health 200 OK\n\
2026-12-13T17:52:02.000Z \u{1b}[31mERROR\u{1b}[0m upstream ERR_CONNECTION_RESET → retrying\n\
{\"level\":\"error\",\"message\":\"Container was OOMKilled (SIGKILL)\",\"trace_id\":\"t_9f2c\",\"edge_location\":\"SJC\"}\n\
src/app.ts(4,7): error TS2322: Type 'string' is not assignable to type 'number'.\n";

/// The normalized text that `scratee-log` extracts from.
fn normalized(input: &str, focus_failures: bool) -> String {
    let options = scratee_log::LogOptions {
        focus_failures,
        top_k: None,
    };
    scratee_log::normalize_log_with(input, &options).text
}

#[test]
fn single_log_file_uses_logs_profile_and_scratee_log() {
    let dir = scratch("log-single");
    let file = dir.join("build.log");
    write(&file, CI_LOG.as_bytes());

    let v = json(&scratee(&["extract", arg(&file)]));
    assert_eq!(v["profile"], "default-tech");
    assert_eq!(v["files_processed"], 1);
    let doc = &v["documents"][0];
    assert_eq!(doc["format"], "log");
    assert_eq!(doc["profile"], "logs");
    assert_eq!(doc["total_lines"], 4);
    assert_eq!(doc["processed_lines"], 4);
    assert_eq!(doc["json_lines_detected"], 1);
    assert_eq!(doc["ansi_stripped"], true);
    assert_eq!(
        doc["input_bytes"].as_u64(),
        u64::try_from(CI_LOG.len()).ok()
    );

    let text = normalized(CI_LOG, false);
    assert_eq!(
        doc["normalized_bytes"].as_u64(),
        u64::try_from(text.len()).ok()
    );
    let terms = doc["terms"].as_array().cloned().unwrap_or_default();
    let names: Vec<&str> = terms.iter().filter_map(|t| t["term"].as_str()).collect();
    for want in ["ERR_CONNECTION_RESET", "OOMKilled", "SIGKILL", "TS2322"] {
        assert!(names.contains(&want), "{want} missing: {names:?}");
    }
    for unwanted in ["INFO", "ERROR", "GET", "OK", "trace_id", "SJC"] {
        assert!(!names.contains(&unwanted), "{unwanted} leaked: {names:?}");
    }
    for t in &terms {
        assert_eq!(t["kind"], "error_code", "{t}");
        assert!(!t["lines"].as_array().is_none_or(Vec::is_empty), "{t}");
        for s in t["spans"].as_array().cloned().unwrap_or_default() {
            let start = usize::try_from(s["start"].as_u64().unwrap_or(0)).unwrap_or(0);
            let end = usize::try_from(s["end"].as_u64().unwrap_or(0)).unwrap_or(0);
            assert_eq!(text.get(start..end), t["term"].as_str(), "{t}");
        }
    }
    let reset = terms.iter().find(|t| t["term"] == "ERR_CONNECTION_RESET");
    assert_eq!(
        reset.map(|t| t["lines"].clone()),
        Some(serde_json::json!([2]))
    );
}

#[test]
fn directory_walk_includes_logs_with_markdown() {
    let dir = scratch("log-walk");
    write(&dir.join("b.md"), b"Use `parseFlow()` with RAG.\n");
    write(&dir.join("a/ci.LOG"), CI_LOG.as_bytes());
    write(&dir.join("c.log.txt"), b"ECONNREFUSED");

    let v = json(&scratee(&["extract", arg(&dir)]));
    let root = arg(&dir).replace('\\', "/");
    assert_eq!(
        doc_paths(&v),
        vec![format!("{root}/a/ci.LOG"), format!("{root}/b.md")]
    );
    assert_eq!(v["documents"][0]["format"], "log");
    assert_eq!(v["documents"][0]["profile"], "logs");
    assert!(v["documents"][1].get("format").is_none());
    assert!(v["documents"][1].get("profile").is_none());

    let out = scratee(&["extract", arg(&dir), "--jsonl"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_default())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["profile"], "logs");
    assert_eq!(lines[0]["format"], "log");
    assert_eq!(lines[1]["profile"], "default-tech");
    // No duplicate keys: each line re-parses to the same number of keys.
    for (raw, v) in text.lines().zip(&lines) {
        assert_eq!(raw.matches("\"profile\":").count(), 1, "{raw}");
        assert!(v.get("engine_version").is_some());
    }
}

#[test]
fn focus_failures_flag_limits_log_lines() {
    let dir = scratch("log-focus");
    let mut log = String::new();
    for i in 1..=50 {
        log.push_str(&format!("INFO heartbeat RAG_{i}\n"));
    }
    log.push_str("FATAL worker crashed: SIGSEGV\n");
    for i in 52..=100 {
        log.push_str(&format!("INFO heartbeat RAG_{i}\n"));
    }
    let file = dir.join("worker.log");
    write(&file, log.as_bytes());

    let full = json(&scratee(&["extract", arg(&file)]));
    let focused = json(&scratee(&["extract", arg(&file), "--focus-failures"]));
    let (full, focused) = (&full["documents"][0], &focused["documents"][0]);
    assert_eq!(full["processed_lines"], 100);
    assert_eq!(focused["total_lines"], 100);
    assert_eq!(focused["processed_lines"], 7);
    let names: Vec<&str> = focused["terms"]
        .as_array()
        .map(|a| a.iter().filter_map(|t| t["term"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(names.first(), Some(&"SIGSEGV"));
    assert_eq!(names.len(), 7);
    assert!(names.contains(&"RAG_48") && names.contains(&"RAG_54"));
    assert!(!names.contains(&"RAG_47"));
    let text = normalized(&log, true);
    assert_eq!(
        focused["normalized_bytes"].as_u64(),
        u64::try_from(text.len()).ok()
    );

    // `--focus-failures` never changes Markdown output.
    let md = json(&scratee(&["extract", SAMPLE]));
    let md_focus = json(&scratee(&["extract", SAMPLE, "--focus-failures"]));
    assert_eq!(md, md_focus);
}

#[test]
fn builtin_profile_names_override_every_file() {
    let dir = scratch("log-profile");
    let file = dir.join("ci.log");
    write(&file, CI_LOG.as_bytes());

    let v = json(&scratee(&[
        "extract",
        arg(&file),
        "--profile",
        "default-tech",
    ]));
    assert_eq!(v["profile"], "default-tech");
    assert!(v["documents"][0].get("profile").is_none());
    assert_eq!(v["documents"][0]["format"], "log");

    let v = json(&scratee(&["extract", SAMPLE, "--profile", "logs"]));
    assert_eq!(v["profile"], "logs");
    assert!(v["documents"][0].get("profile").is_none());
    assert!(v["documents"][0].get("format").is_none());

    let out = scratee(&["extract", SAMPLE, "--profile", "nope"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.starts_with("error: cannot read profile nope"), "{err}");
    assert!(
        err.contains("built-in profiles: default-tech, logs"),
        "{err}"
    );
}

#[test]
fn log_output_is_byte_identical_and_tolerates_invalid_utf8() {
    let dir = scratch("log-bytes");
    let file = dir.join("raw.log");
    let mut bytes = b"\xff\xfe\x00 worker \x1b[31mEPIPE\x1b[0m\r\n".to_vec();
    bytes.extend_from_slice(CI_LOG.as_bytes());
    write(&file, &bytes);

    let a = scratee(&["extract", arg(&file)]);
    let b = scratee(&["extract", arg(&file)]);
    assert!(a.status.success(), "{}", stderr(&a));
    assert_eq!(a.stdout, b.stdout);
    let v = json(&a);
    assert_eq!(
        v["documents"][0]["input_bytes"].as_u64(),
        u64::try_from(bytes.len()).ok()
    );
    let has_epipe = v["documents"][0]["terms"]
        .as_array()
        .is_some_and(|a| a.iter().any(|t| t["term"] == "EPIPE"));
    assert!(has_epipe);
}
