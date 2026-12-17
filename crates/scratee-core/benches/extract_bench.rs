//! Milestone 4: Criterion throughput (MB/s) and latency benchmarks.
//!
//! Inputs are generated deterministically at startup (no I/O beyond the
//! compile-time `include_str!` of the sample fixture):
//!
//! * `markdown/2KB`, `markdown/20KB`, `markdown/200KB`: realistic technical
//!   Markdown: the sample fixture plus numbered sections, so the number of
//!   distinct terms grows with input size, as it would in a real corpus.
//! * `code_heavy/200KB`: worst case: dense inline code, fenced blocks full
//!   of identifiers, many unmatched backtick runs of distinct lengths, links,
//!   HTML comments and multi-byte text on almost every line.
//!
//! Each input is measured for the full pipeline (`Extractor::extract`) and
//! for the tokenizer stage alone (`tokenize`). Criterion reports latency per
//! call (`time`) and, via `Throughput::Bytes`, throughput (`thrpt`) in
//! MiB/s.

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use scratee_core::{Extractor, tokenize};

const SAMPLE: &str = include_str!("../../../fixtures/sample-doc.md");

const KB: usize = 1024;

/// Truncates `s` to at most `max` bytes, on a `char` boundary.
fn truncate_on_char_boundary(mut s: String, max: usize) -> String {
    let mut cut = max.min(s.len());
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

/// Realistic technical Markdown of about `target` bytes.
fn markdown_input(target: usize) -> String {
    let mut s = String::with_capacity(target + 2 * KB);
    s.push_str(SAMPLE);
    let mut n = 0usize;
    while s.len() < target {
        n += 1;
        let _ = write!(
            s,
            "\n## Section {n}: Ingestion → Recovery\n\n\
             When the `ingest_worker_{n}` pipeline sees `ECONNRESET` from the S3 \
             gateway, it calls `retryWithBackoff()` and records `attempt_count`. \
             However, a normal sentence like this one must not produce terms, even \
             with café, résumé and naïve in it. See [RFC-9110](https://example.org/rfc{n}) \
             and CWE-{cwe} before tuning the BM25 and RAG thresholds.\n\n\
             - Retry budget: `MAX_RETRIES_{n}` (default 5)\n\
             - Error mapping: `ERR_UPSTREAM_{n}` → `HTTP_503`\n\
             - Owner: the `LedgerSync{n}` service, see `scratee_core::extract()`\n\n\
             ```rust\n\
             fn handle_{n}(state_root: &[u8]) -> Result<(), Error> {{\n\
             \x20   let max_retry_count = {n};\n\
             \x20   sync_ledger_state(state_root, max_retry_count)\n\
             }}\n\
             ```\n",
            cwe = 20 + n % 900,
        );
    }
    truncate_on_char_boundary(s, target)
}

/// Worst case: almost every byte belongs to inline code, a fence, a link or
/// an identifier, with many unmatched backtick runs per line.
fn code_heavy_input(target: usize) -> String {
    let mut s = String::with_capacity(target + 2 * KB);
    let mut n = 0usize;
    while s.len() < target {
        n += 1;
        // Distinct-length unmatched backtick runs followed by dense code.
        let ticks = "`".repeat(1 + n % 7);
        let _ = write!(
            s,
            "{ticks} `parseFlow_{n}()` `std::mem::drop` `ECONNREFUSED` `E0{e:03}` \
             `ERR_TIMEOUT_{n}` `HTTP_429` `PutObject{n}` `maxRetryCount{n}` \
             `CVE-2026-{cve}` `GHSA-ab12-cd34-ef{g:02}` [`retryWithBackoff()`](api.md#retry-{n}) \
             _RAG_ __state_root__ <!-- note {n} --> U+10FFFF naïve→`snake_case_{n}`\n\
             ```rust\n\
             impl Handler{n} {{ fn on_error_{n}(&self) -> Result<(), IoError> {{ \
             scratee_core::extract(); self.retry_with_backoff(MAX_RETRIES, E0382, EPIPE) }} }}\n\
             let __init__ = HashMapKey{n}::new(); // L2 S3 TLS SIMD BM25 UTF8\n\
             ```\n",
            e = n % 1000,
            cve = 10_000 + n,
            g = n % 100,
        );
    }
    truncate_on_char_boundary(s, target)
}

fn inputs() -> Vec<(&'static str, String)> {
    vec![
        ("markdown/2KB", markdown_input(2 * KB)),
        ("markdown/20KB", markdown_input(20 * KB)),
        ("markdown/200KB", markdown_input(200 * KB)),
        ("code_heavy/200KB", code_heavy_input(200 * KB)),
    ]
}

fn bench_extract(c: &mut Criterion) {
    let extractor = match Extractor::default_tech() {
        Ok(e) => e,
        Err(e) => panic!("default profile must load: {e}"),
    };
    let inputs = inputs();

    // Guard: never benchmark an input that produces nothing.
    for (name, input) in &inputs {
        let terms = extractor.extract(input).terms.len();
        assert!(terms > 0, "{name} produced no terms");
    }

    let mut group = c.benchmark_group("extract");
    for (name, input) in &inputs {
        group.throughput(Throughput::Bytes(input.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(name), input, |b, input| {
            b.iter(|| extractor.extract(black_box(input)));
        });
    }
    group.finish();

    let mut group = c.benchmark_group("tokenize");
    for (name, input) in &inputs {
        group.throughput(Throughput::Bytes(input.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(name), input, |b, input| {
            b.iter(|| tokenize(black_box(input)));
        });
    }
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(4));
    targets = bench_extract
}
criterion_main!(benches);
