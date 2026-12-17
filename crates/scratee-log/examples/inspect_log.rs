//! Prints the normalized text of a log file and the terms found in it, for
//! checking spans and line numbers by eye.
//!
//! ```text
//! cargo run -p scratee-log --example inspect_log -- <PATH> [--focus-failures]
//! ```

use std::process::ExitCode;

use scratee_log::{LogOptions, extract_normalized, logs_extractor, normalize_log_with};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: inspect_log <PATH> [--focus-failures]");
        return ExitCode::FAILURE;
    };
    let options = LogOptions {
        focus_failures: args.any(|a| a == "--focus-failures"),
        top_k: None,
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let extractor = match logs_extractor() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let log = normalize_log_with(&text, &options);
    let result = extract_normalized(&extractor, &log, None);

    println!("--- normalized text ({} bytes) ---", log.text.len());
    for (line, src) in log.text.split('\n').zip(&log.source_lines) {
        println!("{src:>5} | {line}");
    }
    println!(
        "--- {} of {} lines processed, {} JSON, ansi_stripped={} ---",
        result.processed_lines,
        result.total_lines,
        result.json_lines_detected,
        result.ansi_stripped
    );
    for t in &result.terms {
        let slices: Vec<&str> = t
            .spans
            .iter()
            .filter_map(|s| log.text.get(s.start..s.end))
            .collect();
        println!(
            "{:<32} {:<16} {:.3} x{} lines {:?} {:?}",
            t.term,
            format!("{:?}", t.kind),
            t.score,
            t.count,
            t.lines,
            slices
        );
    }
    ExitCode::SUCCESS
}
