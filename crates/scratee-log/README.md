# scratee-log

A log adapter for `scratee-core`. It extracts technical terms from CI/CD,
build and platform logs (Jenkins, GitHub Actions, Vercel, Cloudflare, Splunk,
Kubernetes and others).

## Purpose and role

Raw logs are noisy for a Markdown tokenizer: they contain ANSI colors,
timestamps, UUIDs, commit SHAs, NDJSON envelopes and progress-bar redraws.
`scratee-log` normalizes that text and then runs a `scratee-core` `Extractor`
on the result, normally one built from the embedded `logs` profile. All
log-specific code lives here, so `scratee-core` stays format-agnostic
(ADR-008).

Users: `scratee-cli` (`.log` files), `scratee-api` (`POST /v1/extract/log`),
`scratee-wasm` (`extract_log`, `normalize_log`) and `scratee-mcp`
(`extract_file` on `.log`).

Dependencies: `scratee-core`, `serde`, `serde_json`, `thiserror`.

## Public API

```rust
use scratee_log::{LogOptions, extract_log_str, logs_extractor, normalize_log_with};

let extractor = logs_extractor()?;                       // Extractor::logs()
let options = LogOptions { focus_failures: true, top_k: Some(20) };
let result = extract_log_str(&extractor, raw_log, options)?;

// The spans in `result.terms` index this text:
let normalized = normalize_log_with(raw_log, &options);
let first = &result.terms[0];
assert_eq!(&normalized.text[first.spans[0].start..first.spans[0].end], first.term);
```

| Function | Signature |
|---|---|
| `logs_extractor` | `fn logs_extractor() -> Result<Extractor>` |
| `extract_log_str` | `fn extract_log_str(&Extractor, input: &str, LogOptions) -> Result<LogExtractionResult>` |
| `extract_log_bytes` | `fn extract_log_bytes(&Extractor, bytes: &[u8], LogOptions) -> Result<LogExtractionResult>`: decodes as UTF-8 and replaces invalid sequences with `U+FFFD`. `input_bytes` is `bytes.len()`. |
| `extract_log_file` | `fn extract_log_file(&Extractor, path: &Path, LogOptions) -> Result<LogExtractionResult>`: not compiled on `wasm32`. |
| `extract_normalized` | `fn extract_normalized(&Extractor, &NormalizedLog, top_k: Option<usize>) -> LogExtractionResult` |
| `normalize_log` | `fn normalize_log(input: &str) -> NormalizedLog`: default options. |
| `normalize_log_with` | `fn normalize_log_with(input: &str, &LogOptions) -> NormalizedLog`: only `focus_failures` affects normalization. |

The functions take any `Extractor`. With `Extractor::default_tech()`, the
result's `profile` is `"default-tech"`.

### Types

```rust
pub struct LogOptions {
    pub focus_failures: bool,   // default false
    pub top_k: Option<usize>,   // default None (all terms)
}

pub struct LogTerm {
    pub term: String,
    pub normalized: String,
    pub kind: TermKind,
    pub score: f64,
    pub count: usize,
    pub spans: Vec<Span>,       // UTF-8 byte ranges into the NORMALIZED text
    pub lines: Vec<usize>,      // 1-indexed INPUT lines, ascending, deduplicated
}

pub struct LogExtractionResult {
    pub engine_version: String,
    pub profile: String,            // normally "logs"
    pub total_lines: usize,         // a trailing newline does not start a new line
    pub processed_lines: usize,     // all lines, or the failure windows
    pub json_lines_detected: usize,
    pub ansi_stripped: bool,
    pub input_bytes: usize,
    pub normalized_bytes: usize,
    pub terms: Vec<LogTerm>,        // score desc, term asc, kind asc
    pub metadata_tags: Vec<String>,
}

pub struct NormalizedLog {
    pub text: String,               // what the spans index
    pub line_starts: Vec<usize>,    // byte offset of each normalized line
    pub source_lines: Vec<usize>,   // input line for each normalized line
    pub total_lines: usize,
    pub processed_lines: usize,
    pub json_lines_detected: usize,
    pub ansi_stripped: bool,
    pub input_bytes: usize,
}
// NormalizedLog::source_line(offset) -> Option<usize>
```

Public constants in `normalize`: `FAILURE_MARKERS`, `FAILURE_CONTEXT_LINES`
(`3`), `JSON_PAYLOAD_KEYS` and `NESTED_PAYLOAD_KEYS`.

Example output (real result from `tests/fixtures/ci-failure.log` with
`focus_failures: true, top_k: Some(3)`):

```json
{
  "engine_version": "0.1.0",
  "profile": "logs",
  "total_lines": 20,
  "processed_lines": 17,
  "json_lines_detected": 2,
  "ansi_stripped": true,
  "input_bytes": 1936,
  "normalized_bytes": 1080,
  "terms": [
    { "term": "InvoiceService", "normalized": "invoiceservice", "kind": "identifier",
      "score": 0.441383, "count": 2,
      "spans": [{ "start": 929, "end": 943 }, { "start": 951, "end": 965 }], "lines": [18] },
    { "term": "CrashLoopBackOff", "normalized": "crashloopbackoff", "kind": "error_code",
      "score": 0.4, "count": 1, "spans": [{ "start": 777, "end": 793 }], "lines": [16] },
    { "term": "ECONNREFUSED", "normalized": "econnrefused", "kind": "error_code",
      "score": 0.4, "count": 1, "spans": [{ "start": 519, "end": 531 }], "lines": [14] }
  ],
  "metadata_tags": ["invoiceservice", "crashloopbackoff", "econnrefused"]
}
```

### Errors

`ScrateeLogError` is `#[non_exhaustive]`:

| Variant | When |
|---|---|
| `Extractor(scratee_core::ScrateeError)` | The extractor could not be built. This happens only if an embedded profile is invalid, which the tests rule out. |
| `Io(std::io::Error)` | `extract_log_file` could not read the file. |

`extract_log_str` and `extract_log_bytes` never fail today. They return a
`Result` so the signature can stay the same if limits are added.

## Noise-stripping rules

Normalization works line by line (`\n` and `\r\n`):

1. **Clean.** Removes ANSI CSI, OSC and other `ESC` sequences, plus orphan
   SGR codes like `[31m` whose `ESC` was lost. A lone `\r` becomes a space.
   Other control characters except `\t` are removed.
2. **Unwrap JSON.** A JSON-object line, optionally after a plain prefix such
   as a timestamp, is replaced by the string values of its payload keys
   (`message`, `msg`, `error`, `stack`, `level`, `code`, `reason`, …,
   matched case-insensitively and searched up to 8 levels deep). Other keys
   such as `trace_id` and `edge_location` are dropped. Newlines inside values
   become separate normalized lines.
3. **Strip noise.** URLs, timestamps (ISO-8601, syslog, common-log),
   bare `hh:mm:ss` times, UUIDs, Cloudflare Ray IDs, and standalone hex
   strings of 8+ characters that mix digits and letters (SHAs, hashes) are
   each replaced by one space, so neighboring tokens never glue together.
4. **Split qualified names.** The dots in a dotted name that is not called
   with `()` become spaces: `java.lang.NullPointerException` yields
   `NullPointerException`, while `pkg.method()` stays whole.
5. **Neutralize Markdown.** `<!--` and reference-definition-shaped lines such
   as `[ERROR]: …` are defused, so the Markdown tokenizer does not hide them.

With `focus_failures`, only lines that contain a failure marker are kept,
plus 3 lines of context on each side. Markers are case-insensitive
substrings: `error`, `err!`, `err_`, `fatal`, `panic`, `exception`, `fail`,
`killed`, `timeout`, `timed out`, `etimedout`, `errno`, `exit code`,
`traceback`, `refused`, `denied`, `abort`, `critical`, `segfault`,
`sigsegv`, `sigkill` and `crashloopbackoff`. A log with no failure line then
has `processed_lines: 0`.

The `logs` profile also classifies POSIX signals (`SIGKILL`), Kubernetes
states (`OOMKilled`, `CrashLoopBackOff`), npm codes (`ELIFECYCLE`), Vercel
runtime errors, prefixed compiler codes (`TS2322`, `CS0246`, `MSB3073`,
`LNK2019`, `NU1101`, `SC2086`) and `*Error` / `*Exception` types as
`error_code`. Its stopwords drop log levels, HTTP verbs, units, time zones
and structured-log field names.

## Guarantees and design constraints

- **Offsets.** `spans` are UTF-8 byte ranges into `NormalizedLog::text`, not
  into the raw input. `lines` maps each term back to 1-indexed input lines.
  Normalization works only on `char` boundaries, so its output is always
  valid UTF-8.
- **Deterministic and linear.** The same input, extractor and options always
  give the same result.
- **No panics** on any input, including invalid UTF-8 through
  `extract_log_bytes`.
- **No logging.** Error messages never contain log text or file paths.
- **Portable.** Compiles for `wasm32-unknown-unknown`. Only
  `extract_log_file` is compiled out there.
- **Local only.** No network or async code.

## Development

```bash
cargo test -p scratee-log
cargo run -p scratee-log --example inspect_log -- crates/scratee-log/tests/fixtures/ci-failure.log --focus-failures
```
