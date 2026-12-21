# SCRATEE v1 Architecture Decision Records

Keep this file frozen until v1 (`scratee-core`, `scratee-cli`, and the first public benchmark) ships. Do not add new ADRs before `tokenizer.rs` compiles and passes tests.

---

## ADR-001: Pure Synchronous Core (`scratee-core`)
- **Decision:** `scratee-core` will have zero async runtime, zero network I/O, and zero logging dependencies.
- **Rationale:** Guarantees deterministic execution, sub-millisecond cold starts, trivial unit testing, and easy embedding into CLIs, servers, or WASM later.

## ADR-002: Original-Input UTF-8 Byte Offsets
- **Decision:** Every extracted term reports `(start, end)` byte offsets pointing directly into the unmodified input `&str`.
- **Rationale:** Downstream highlighters, linters, and RAG chunkers need exact slicing (`&input[span.start..span.end]`). Mutating or stripping Markdown into a new buffer before tokenization causes offset drift and subtle UTF-8 bugs.

## ADR-003: Precedence-Ordered Deterministic Matchers
- **Decision:** Classify candidate tokens via 5 ordered matchers (`CveId` > `ErrorCode` > `FunctionSymbol` > `Identifier` > `Acronym`) rather than probabilistic NER or LLM calls.
- **Rationale:** Avoids overlapping/conflicting labels on the same span, guarantees repeatability, and eliminates per-token inference costs.

## ADR-004: Single Embedded Default Profile for v1
- **Decision:** Ship exactly one profile (`crates/scratee-core/profiles/default-tech.toml`), embedded into the binary via `include_str!` with an optional `--profile` override in `scratee-cli`.
- **Rationale:** Building multiple domain packs before validating extraction precision on real docs creates premature complexity.

## ADR-005: Library + CLI First, Then a Thin HTTP Wrapper
- **Status:** Amended 2026-12-08. Originally "No HTTP API in v1": defer `scratee-api`, Docker images, authentication, and billing until `scratee-core` and `scratee-cli` were benchmarked on a real public docs corpus and run by at least one external developer.
- **Decision:** With the first public benchmark done (`BENCHMARK.md`, `rust-lang/book`), add `crates/scratee-api`: a thin, stateless HTTP wrapper (`GET /health`, `POST /v1/extract`) plus a minimal Dockerfile.
  - Async and HTTP dependencies (`axum`, `tokio`, `tower-http`) are allowed **only** in `scratee-api`. `scratee-core` stays pure per ADR-001, and `scratee-cli` stays synchronous.
  - `scratee-api` builds one `Extractor` at startup and shares it read-only. It runs extraction on the blocking pool, caps request bodies at 2 MB, and never logs request bodies or extracted terms.
  - Authentication, rate limiting, billing, persistence, and multiple profiles over HTTP remain deferred.
- **Rationale:** The engine is now measured on a real corpus, and an HTTP wrapper makes it usable from non-Rust callers and containers. Keeping the wrapper thin and isolated means it cannot weaken the core's determinism or purity guarantees.
- **Open item:** The "run by at least one external developer" condition is not yet confirmed. Gather that feedback before adding anything beyond this thin wrapper.

## ADR-006: PDF Input via a Separate `scratee-pdf` Adapter
- **Status:** Accepted 2026-12-10.
- **Decision:** Add `crates/scratee-pdf`, which reads PDF text and feeds it to `scratee-core` page by page. `scratee-cli` picks up `.pdf` files, and `scratee-api` adds `POST /v1/extract/pdf` (raw bytes, 10 MB cap, parsing on the blocking pool).
  - `scratee-core` stays unchanged: no PDF dependency, no I/O (ADR-001).
  - PDF parsing uses `lopdf` (pure Rust, no C or system libraries, default features off). Text is read with a small content-stream walker built on `lopdf`'s font decoding, because `lopdf::Document::extract_text` emits no line break for `Td`/`TD`/`Tm` moves, which fuses separate lines into one token.
  - Page text is normalized before extraction (CRLF to LF, control characters stripped, identifiers wrapped after `-`/`_` rejoined). Spans index the **normalized page text**, not the PDF bytes; ADR-002 holds for that string, which `scratee_pdf::read_pdf_text` returns.
  - A PDF with pages but no extractable text is a valid result with `is_likely_scanned: true`, not an error. Password-protected files are an error (`EncryptedPdf`, HTTP 422); owner-password-only files are read.
  - Work is bounded per document: one budget (256 MiB by default) covers every decoded content stream, `/ToUnicode` CMap and the extracted text, so content or fonts shared by many pages are charged each time they are used; font encodings are decoded once per font object; pages are capped at 10,000. `/Contents` must be absent, `null`, or a stream (or array of streams) by reference, and a `FlateDecode` stream that will not decode is an error rather than a blank page. A `lopdf` panic is caught and reported as an invalid PDF; deep nesting is bounded by `lopdf`'s own parser depth limit (tested on a 1 MiB stack).
  - `scratee-api` uses a tighter 64 MiB budget per request, since it serves many requests at once.
  - Rejoining wrapped identifiers is linear time: fragments longer than 128 bytes are never joined.
- **Rationale:** Technical specifications and advisories are often published only as PDF. A separate adapter adds that input format without weakening the core's purity, determinism or offset guarantees.
- **Not included:** OCR, text in Form XObjects and annotations, multipart uploads, and passwords supplied by the caller.

## ADR-007: Browser Use via a Separate `scratee-wasm` Crate
- **Status:** Accepted 2026-12-10.
- **Decision:** Add `crates/scratee-wasm`, a `cdylib` that exports `extract(text, topK?)` and `extract_pdf(bytes, topK?)` through `wasm-bindgen`, plus a single-file demo page (`demo/index.html`, no build tooling beyond `wasm-bindgen` itself).
  - `wasm-bindgen` and `serde-wasm-bindgen` are allowed **only** in `scratee-wasm`. `scratee-core` and `scratee-pdf` gain no new dependencies; `scratee-pdf`'s file-path helpers are compiled out on `wasm32`.
  - `lopdf` gets its `wasm_js` feature on `wasm32-unknown-unknown` only, because it depends on `getrandom` (used to write encrypted files, never when reading).
  - PDF extraction in the browser uses a 64 MiB decompression budget, as in `scratee-api`. Work runs on the calling thread, so the demo caps uploads at 10 MB.
- **Rationale:** Letting people try the engine on their own documents without installing anything or sending files to a server keeps the "local, deterministic" promise visible.
- **Known risk:** `lopdf`'s glyph-name lookup compiles to a single ~530 KB WebAssembly function. After repeated PDF calls, Node 24's V8 aborted with `Fatal process out of memory: Zone` while optimizing it. Chrome 158 survived 40 consecutive runs plus idle time. If other engines or Node are targeted, vendor `lopdf` with that match replaced by a sorted table.


## ADR-008: Log Input via a `scratee-log` Adapter and a `logs` Profile
- **Status:** Accepted 2026-12-13. Amends ADR-004 (single embedded profile).
- **Decision:** Add a second embedded profile, `crates/scratee-core/profiles/logs.toml` (`Profile::logs()`, `Extractor::logs()`, and `Profile::builtin(name)` for lookup by name), and `crates/scratee-log`, which normalizes CI/CD, build and platform logs (Jenkins, GitHub Actions, Vercel, Cloudflare, Splunk, Kubernetes) before running `scratee-core` on them. `scratee-cli` picks up `.log` files (`--focus-failures`; `--profile` also takes a built-in name), `scratee-api` adds `POST /v1/extract/log` (JSON, 5 MB cap, blocking pool), `scratee-mcp`'s `extract_file` accepts `.log` (5 MB cap), and `scratee-wasm` exports `extract_log` and `normalize_log` for the web playground.
  - `scratee-core` gains no I/O, async or log-specific code. Its only change is an optional `[error_codes]` profile table (`exact`, `digit_prefixes`, `pascal_suffixes`), checked right after the built-in error-code matcher, so `SIGKILL`, `OOMKilled`, `TS2322` and `TypeError` are `error_code` under `logs`. `default-tech` has no such table, so its output is unchanged. The matchers stay configuration-free (`Matchers::new()`); the rules live in the profile passed to `classify`.
  - Normalization is line based and deterministic: ANSI/OSC escapes and control characters are removed; JSON-object lines are replaced by the string values of a fixed, ordered list of payload keys (`message`, `msg`, `error`, `stack`, `exception`, `reason`, `level`, `code`, …, searched in nested objects and arrays to depth 8), so schema keys never become terms; URLs, timestamps, UUIDs, Ray IDs and 8+ character hex strings with digits and letters become one space; dotted names not called with `()` are split; `<!--` and `[label]:` shapes, which the Markdown tokenizer would hide, are defused. Spans index the **normalized log text**, not the raw bytes; ADR-002 holds for that string, which `scratee_log::normalize_log_with` returns. Each term also lists its 1-indexed input lines.
  - `focus_failures` (off by default) keeps only lines with a failure marker plus 3 lines of context on each side.
  - `scratee-log` depends only on `scratee-core`, `serde`, `serde_json` and `thiserror`, and compiles for `wasm32-unknown-unknown`; its file helper is compiled out there. Invalid UTF-8 is decoded lossily rather than rejected, because real logs often hold stray bytes.
- **Rationale:** Failing CI runs and production incidents surface first in logs, and their identifiers (error codes, signals, exception types) are exactly what SCRATEE extracts well. Raw logs bury them under colors, timestamps, IDs and JSON keys, and log boilerplate (`INFO`, `GET`, `UTC`) crowds the acronym list. A separate adapter and profile handle that without weakening the core's purity, determinism or offset guarantees.
- **Not included:** multi-line (pretty-printed) JSON records, log-format auto-detection for `.txt` input, streaming of logs larger than memory, and per-provider parsers.


## ADR-009: Pre-Launch Extraction Fixes, Log Ranking, and CLI/MCP Output Ergonomics
- **Status:** Accepted 2026-12-17. Amends ADR-008 (log normalization and failure windows).
- **Decision:**
  - **`scratee-core`.** Acronyms skip a built-in `ACRONYM_STOPWORDS` list (shouted header and log words such as `FILTER`, `SMART`, `REPORT`, `STATUS`, and Roman numerals `II` to `VIII`) on top of profile stopwords. Dotted acronyms (`R.A.M.`, `C.P.U.`, `I.E.E.E.`: 3+ single capitals, or the pairs `A.I`, `I.O`, `U.S`) are `acronym`s; `matchers::normalize_term` drops their dots, so `R.A.M.` and `RAM` group as one term (`ram`). Spans still cover each exact spelling, so ADR-002 holds; the only change is that `normalized` is the lowercased span text *without dots* for dotted acronyms. Two-letter initials (`J.R.`) are not acronyms. No span capping in the core or in `scratee-wasm`: the browser highlighter needs every span.
  - **`scratee-pdf`.** A `rejoin_small_caps` normalization pass (on by default) rejoins LaTeX small caps split by text extraction (`O NGARO` → `Ongaro`) before extraction, with guards for `A`/`I` and common acronyms (`A TCP`, `I O`, `C API`).
  - **`scratee-log`.** Failure detection runs *before* framing is stripped and also accepts Android logcat `E`/`F` severities and new markers (`crashed`, `exited abnormally`, `alert`, `oom` at a word start, `reset by peer`); benign init lines ending in `done`/`ready` (`… exception support... done.`) do not count. Syslog and logcat framing prefixes are then removed. `NormalizedLog::failure_lines` records failure lines, and `extract_normalized` rescales scores in raw-score space: error codes and CVE IDs ×2, terms on failure lines ×1.5, identifiers only on context lines ×0.6, identifiers on more than 80% of ≥ 20 processed lines ×0.05.
  - **`scratee-cli`.** `--format auto|table|json` (default `auto`: a compact aligned table when stdout is a terminal, compact JSON otherwise, so pipes and scripts are unchanged), `--json`, `--color auto|always|never` (respects `NO_COLOR` and `CLICOLOR_FORCE`), `-o/--output` (indented UTF-8 JSON written with `std::fs::write`, avoiding PowerShell 5.1's UTF-16 redirection), and a default cap of 5 `spans`/`lines` per term in JSON with an exact `count` and `"spans_truncated": true` (`--max-spans N`, `--all-spans`). The report's top-level `profile` is the one profile all documents used, or `"mixed"`.
  - **`scratee-mcp`.** The same 5-entry cap by default, with an `all_spans` argument on both extraction tools. Uncapped output is byte-identical to the library results.
- **Rationale:** Real PDFs (USENIX/ACM papers) and LogHub logs (OpenSSH, Linux syslog, HealthApp, Android) surfaced bogus acronyms (`NGARO`, `SMART`, `III`), framing noise (`LabSZ`, `KeyguardUpdateMonitor`) and single root causes (`ERR_DATA_INSERT`, `ClassCastException`) ranked below routine context. Full span lists for frequent terms made CLI and MCP output hard to read and expensive for agents.
- **Not included:** a full-screen TUI (`ratatui`, `crossterm`), clipboard support, and table-formatting crates. The table is plain Rust column math with `anstyle`/`anstream`, which `clap` already pulls in.


## ADR-010: Interactive Terminal Explorer in a Separate `scratee-tui` Crate
- **Status:** Accepted 2026-12-21. Amends ADR-009, which listed a full-screen TUI (`ratatui`, `crossterm`) as not included.
- **Decision:** Add `crates/scratee-tui`, a `scratee-tui <PATH>` binary that shows the ranked terms beside their source context, with each hit highlighted by its exact byte span. Keys: `j`/`k`/`g`/`G` move, `/` filters, `n`/`N` cycle hits, `f` toggles focus-failures (`.log`), `e` exports JSON.
  - `ratatui` and `crossterm` are allowed **only** in `scratee-tui`. `scratee-core`, `scratee-log`, `scratee-pdf`, `scratee-wasm` and `scratee-cli` gain no dependencies, and `scratee-cli` keeps its plain-text table (ADR-009).
  - The TUI calls the same library functions as the other surfaces: `Extractor::extract`, `scratee_log::normalize_log_with` + `extract_normalized`, and `scratee_pdf::read_pdf_text` + `extract_page_texts`. It keeps the normalized text that each span indexes, so ADR-002 holds for every highlight. Highlight slicing goes through `str::get`. A span that does not fit is drawn without a highlight instead of panicking.
  - More keys narrow and move the view without extracting again: `1`–`6` hide or show kinds, `s` cycles the order (score, count, first appearance), `J`/`K` and `Ctrl-d`/`Ctrl-u` scroll the source, `Enter` shows it full-screen, and `?` lists every key.
  - `--baseline <FILE>` compares the file against a passing run: terms the baseline never mentions (matched by normalized form) are marked new, and `b` lists only those. The baseline is extracted whole with the same extractor, without `top_k` or focus-failures, because a passing log usually has no failure lines and narrowing it would make every term look new. Exports record the baseline path and the new terms. Terms only in the baseline are not shown.
  - Input files over 64 MiB are refused before they are read (`--max-mb N` changes the limit, `0` removes it). Without a limit, a multi-GB log would freeze the terminal while it loads. `--color auto|always|never` follows the CLI's rules (`NO_COLOR`, `CLICOLOR_FORCE`). With colors off, bold, dim, reverse video and underline carry the meaning.
  - Export writes the listed terms (with the `top_k` cap, the filter and the hidden kinds applied) as indented UTF-8 JSON to `<input_stem>.scratee.json` next to the input, with `std::fs::write`. Spans are not capped.
  - It makes no network calls and does no logging. A panic hook restores raw mode and the main screen.
  - Published to crates.io as `scratee-tui` (`cargo install scratee-tui`); not bundled in GitHub Release archives or install scripts until it has had outside feedback.
- **Rationale:** Triage often means switching between a ranked term list and the place a term occurs. The JSON and table outputs give the list but not the context. A separate crate adds an interactive view without adding terminal dependencies to the libraries, the WebAssembly build or the CLI.
- **Not included:** opening directories, editing, clipboard support, mouse input, per-page PDF term views, and syntax highlighting.
