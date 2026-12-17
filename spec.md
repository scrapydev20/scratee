# SCRATEE v1 Technical Specification

## 1. Purpose

Extract exact technical identifiers from Markdown documentation deterministically, returning typed matches with exact UTF-8 byte offsets and normalized scores so downstream RAG/search pipelines can index exact terms without LLM overhead.

## 2. Hard Constraints (`scratee-core`)

1. **Synchronous only:** No `tokio`, no `async`/`await`.
2. **Zero network:** No HTTP clients or external calls.
3. **Zero logging:** No `println!`, `eprintln!`, `log`, or `tracing` inside `scratee-core`.
4. **Deterministic:** Identical `(input, profile)` must produce byte-for-byte identical output across runs and platforms.
5. **UTF-8 safe:** Every returned `(start, end)` byte offset MUST satisfy:
   - `start < end <= input.len()`
   - `input.is_char_boundary(start) && input.is_char_boundary(end)`
   - `&input[start..end] == match.raw_text`

## 3. Core Data Model (`scratee-core`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TermKind {
    CveId,          // e.g., CVE-2026-18421, CWE-79, GHSA-jfh8-c2jp-5v3q
    StandardId,     // e.g., EIP-1559, EIP-8037, ERC-20, RFC-9110
    ErrorCode,      // e.g., ERR_CONNECTION_RESET, ECONNREFUSED, E0382, HTTP_429
    FunctionSymbol, // e.g., parseFlow(), std::mem::drop, scratee_core::extract()
    Identifier,     // e.g., state_root, PutObject, SlowDown, maxRetryCount
    Acronym,        // e.g., RAG, BM25, TLS, SIMD, L2, API
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Span {
    pub start: usize, // inclusive UTF-8 byte offset in original input
    pub end: usize,   // exclusive UTF-8 byte offset in original input
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedTerm {
    pub term: String,           // canonical display form
    pub normalized: String,     // lowercase normalized tag for metadata filtering
    pub kind: TermKind,
    pub score: f64,             // normalized in [0.0, 1.0]
    pub count: usize,           // number of occurrences in document
    pub spans: Vec<Span>,       // sorted ascending by span.start
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractionResult {
    pub engine_version: String,
    pub profile: String,
    pub input_bytes: usize,
    pub terms: Vec<ExtractedTerm>, // sorted by score desc, then term asc
    pub metadata_tags: Vec<String>, // deduplicated normalized tags in rank order
}
```

## 4. Pipeline Architecture (`scratee-core`)

### Stage 1: `tokenizer.rs`

- Scans the raw UTF-8 `&str` without mutating byte indices.
- Tracks lightweight Markdown context for each token:
  - `InHeading` (lines starting with `#`)
  - `InInlineCode` (between single backticks)
  - `InCodeFence` (between triple backticks ` ``` `)
  - `Body` (normal prose)
- Emits `Token<'a> { text: &'a str, span: Span, context: TokenContext }`.
- Never strips Markdown by building a new string before computing spans; all spans MUST map directly to the original input string.

### Stage 2: `matchers.rs`

Applies the 6 deterministic matchers in strict precedence order so a token is classified once by its highest-specificity kind:

1. `CveId`: Security advisory IDs (`CVE-YYYY-NNNN+`, `CWE-NNN`, `GHSA-...`).
2. `StandardId`: Protocol and standard IDs (`EIP-NNNN`, `ERC-NNN`, `RFC-NNNN`). These are not vulnerabilities, so they never classify as `CveId`.
3. `ErrorCode`: Compiler/system/service error codes (`E0382`, `ERR_[A-Z0-9_]+`, `E[A-Z]{4,}`, `HTTP_[45]\d\d`).
4. `FunctionSymbol`: Explicit call/path symbols (`fooBar()`, `snake_fn()`, `mod::func`, `pkg.method()`).
5. `Identifier`: `snake_case`, `camelCase`, `PascalCase`, `SCREAMING_SNAKE_CASE` (minimum length 3, excluding normal sentence-initial capitalized English words).
6. `Acronym`: 2-6 uppercase alphanumeric tokens (`RAG`, `BM25`, `TLS`, `L2`, `CPU`) filtered against profile stopwords.

### Stage 3: `scorer.rs`

- Aggregates identical `(normalized, kind)` occurrences across the document.
- Computes deterministic score from:
  - Base weight by `TermKind` (from `default-tech.toml`)
  - Logarithmic frequency factor: `1.0 + (count as f64).ln()`
  - Context boost: max boost observed across occurrences (`InHeading` > `InInlineCode` > `InCodeFence` > `Body`)
- Normalizes scores into `[0.0, 1.0]` using a deterministic formula (e.g., `raw / (raw + k)` or dividing by max raw score, documented in code and unit-tested).
- Deterministic tie-breaking: sort by `score` descending (using `f64::total_cmp`), then `term` ascending, then `kind` ascending.

### Stage 4: `profile.rs`

- Loads `crates/scratee-core/profiles/default-tech.toml` via `toml` + `serde`.
- Also embeds `default-tech.toml` via `include_str!` so `Profile::default_tech()` works with zero filesystem access.

## 5. CLI Specification (`scratee-cli`)

Package name: `scratee` (in `crates/scratee-cli`). Binary name: `scratee`

### Command: `scratee extract <PATH>`

- `<PATH>` may be a single `.md` file or a directory (walked recursively for `.md` / `.mdx` files, sorted deterministically by relative path).
- Flags:
  - `--profile <FILE>`: optional path to a custom TOML profile (defaults to embedded `default-tech.toml`).
  - `--top-k <N>`: optional limit on returned terms per document.
  - `--pretty`: pretty-print JSON (default: compact JSON).
  - `--jsonl`: emit one JSON object per line when scanning a directory (ideal for piping into RAG ingestion scripts).
- Exit codes:
  - `0` on success
  - Non-zero with clean stderr error message on invalid path/profile

### Directory JSON Output Schema (default)

```json
{
  "engine_version": "0.1.0",
  "profile": "default-tech",
  "files_processed": 1,
  "documents": [
    {
      "path": "fixtures/sample-doc.md",
      "input_bytes": 1234,
      "terms": [],
      "metadata_tags": []
    }
  ]
}
```

## 6. Benchmark Requirement (v1 Exit Criteria)

- Pick **one** public Markdown documentation repository (recommended: `rust-lang/book` `src/` folder or `tokio-rs/axum` docs).
- Add a Criterion benchmark in `crates/scratee-core/benches/extract_bench.rs` measuring throughput (`MB/s`) and latency on small (2 KB), medium (20 KB), and large (200 KB) Markdown inputs.
- Run `scratee extract` on the full public docs folder and record:
  - Total files & total bytes processed
  - Total wall-clock time & throughput (MB/s)
  - Top 20 extracted identifiers
  - 5 real false positives or missed edge cases (honest failure analysis)
- Publish results in `BENCHMARK.md` regardless of how good or rough they look.
