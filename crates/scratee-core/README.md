# scratee-core

Deterministic technical-term extraction from Markdown and plain text, with
exact UTF-8 byte offsets into the original input.

## Purpose and role

`scratee-core` is the hub of the SCRATEE workspace. Every other crate is a
spoke around it:

```
                 ┌─────────────┐───► scratee-cli   (local / CI binary)
 scratee-log ───►│             │───► scratee-tui   (interactive explorer)
 scratee-pdf ───►│ scratee-core│───► scratee-api   (stateless HTTP)
 Markdown/text ─►│             │───► scratee-wasm  (browser)
                 └─────────────┘───► scratee-mcp   (stdio MCP server)
```

- **Adapters** (`scratee-log`, `scratee-pdf`) turn logs and PDFs into text
  and call this crate. They contain all format-specific code, so this crate
  has none.
- **Surfaces** (`scratee-cli`, `scratee-tui`, `scratee-api`, `scratee-wasm`,
  `scratee-mcp`) wrap the same `Extractor`, so every surface returns the same
  JSON for the same input.

The crate depends only on `regex`, `serde`, `thiserror` and `toml`. It has no
I/O, network, async runtime or logging.

## Pipeline

1. **Tokenize** (`tokenizer.rs`). This step is Markdown-aware: it tags each
   token with a `TokenContext` (`heading`, `inline_code`, `code_fence`,
   `body`) and never copies or rewrites the input.
2. **Classify** (`matchers.rs`). Six matchers are tried in order of
   precedence, and the first one that accepts a token wins:

   | # | `kind` | Examples |
   |---|---|---|
   | 1 | `cve_id` | `CVE-2026-18421`, `CWE-79`, `GHSA-jfh8-c2jp-5v3q` |
   | 2 | `standard_id` | `EIP-1559`, `ERC-20`, `RFC-9110` |
   | 3 | `error_code` | `E0382`, `ERR_CONNECTION_RESET`, `ECONNREFUSED`, `HTTP_503`, plus the profile's `[error_codes]` rules |
   | 4 | `function_symbol` | `parseFlow()`, `pkg.method()`, `std::mem::drop` |
   | 5 | `identifier` | `snake_case`, `camelCase`, `PascalCase`, `SCREAMING_SNAKE_CASE` |
   | 6 | `acronym` | `RAG`, `BM25`, `TLS`, `L2` (2–6 uppercase alphanumerics), and dotted `R.A.M`, `I.E.E.E` |

   Acronyms skip the profile's stopwords plus a built-in list
   (`ACRONYM_STOPWORDS`) of shouted header and log words (`FILTER`,
   `SMART`, `REPORT`, `STATUS`, `TOTAL`, `INFO`, `NULL`, …) and Roman
   numerals (`II` to `VIII`). A dotted acronym needs 3+ single capital
   letters (`R.A.M.`, `C.P.U.`), or is one of `A.I`, `I.O`, `U.S`; author
   initials such as `J.R.` and lowercase forms such as `e.g.` are not
   acronyms. A sentence-ending `.` is never part of the span.

3. **Score and rank** (`scorer.rs`). Occurrences are grouped by
   `(normalized, kind)`, where `normalized` is the ASCII-lowercased text
   (`matchers::normalize_term`; dotted acronyms also drop their dots, so
   `R.A.M.` and `RAM` are one term, `ram`, whose spans still cover each
   exact spelling). Groups are scored as follows:

   ```text
   raw   = kind_weight(kind) * (1 + ln(count)) * max_context_boost
   score = round6(raw / (raw + saturation_k))
   ```

   Terms are sorted by `score` descending (`f64::total_cmp`), then `term`
   ascending, then `kind` ascending.

## Public API

### `Extractor`

```rust
use scratee_core::Extractor;

let extractor = Extractor::default_tech()?;           // embedded `default-tech` profile
let logs = Extractor::logs()?;                        // embedded `logs` profile
let custom = Extractor::new(scratee_core::Profile::from_toml_str(toml_src)?)?;

let result = extractor.extract("Retry on `ECONNREFUSED` via `retryWithBackoff()`.");
let name: &str = &extractor.profile().name;
```

| Item | Signature | Notes |
|---|---|---|
| `Extractor::new` | `fn new(profile: Profile) -> Result<Extractor>` | Validates and normalizes the profile, then compiles the matchers. |
| `Extractor::default_tech` | `fn default_tech() -> Result<Extractor>` | Uses `profiles/default-tech.toml`, embedded with `include_str!`. |
| `Extractor::logs` | `fn logs() -> Result<Extractor>` | Uses `profiles/logs.toml`, embedded. |
| `Extractor::profile` | `fn profile(&self) -> &Profile` | |
| `Extractor::extract` | `fn extract(&self, input: &str) -> ExtractionResult` | **Infallible.** |

Building an extractor is the only fallible step. Build one once and reuse it:
`Extractor` is `Clone`, and every surface shares one through an `Arc`.

### Other exports

| Item | Purpose |
|---|---|
| `tokenize(input: &str) -> Vec<Token<'_>>` | Stage 1 on its own. Infallible, linear time. |
| `Matchers::new() -> Result<Matchers>`, `Matchers::classify(&self, text, &Profile) -> Option<TermKind>` | Stage 2 on its own. Also exposes `is_cve_id`, `is_standard_id`, `is_error_code`, `is_function_symbol` and `is_identifier`. |
| `scorer::{score, sort_terms, metadata_tags, raw_score, normalize, Occurrence, SCORE_DECIMALS}` | Stage 3. Adapters use `metadata_tags` to rebuild tags after `top_k` truncation. |
| `Profile::{default_tech, logs, builtin, from_toml_str, validate, into_normalized, kind_weight, context_boost}` | Profile loading and validation. |
| `profile::{DEFAULT_TECH, LOGS, BUILTIN_PROFILES, DEFAULT_TECH_TOML, LOGS_TOML}` | Built-in profile names and their embedded TOML source. |
| `ENGINE_VERSION: &str` | The crate version, reported in every result. |

### Key types (`types.rs`)

All types derive `Serialize` and `Deserialize`. Enums serialize as
`snake_case`.

```rust
pub struct Span { pub start: usize, pub end: usize }        // half-open [start, end), UTF-8 bytes

pub enum TermKind { CveId, StandardId, ErrorCode, FunctionSymbol, Identifier, Acronym }
pub enum TokenContext { Heading, InlineCode, CodeFence, Body }

pub struct Token<'a> { pub text: &'a str, pub span: Span, pub context: TokenContext }

pub struct ExtractedTerm {
    pub term: String,        // canonical display form
    pub normalized: String,  // ASCII-lowercased tag
    pub kind: TermKind,
    pub score: f64,          // [0.0, 1.0], rounded to 6 decimals
    pub count: usize,        // == spans.len()
    pub spans: Vec<Span>,    // ascending by start
}

pub struct ExtractionResult {
    pub engine_version: String,
    pub profile: String,
    pub input_bytes: usize,
    pub terms: Vec<ExtractedTerm>,  // score desc, term asc, kind asc
    pub metadata_tags: Vec<String>, // deduplicated `normalized` values in rank order
}
```

`Span` also provides `new`, `len`, `is_empty` and
`slice(&self, input) -> Option<&str>`, which never panics.

Example `ExtractionResult` (real output for
`# Retry policy\n\nOn `ECONNREFUSED`, call `retryWithBackoff()`. See RFC-9110 and CVE-2026-18421.\n`):

```json
{
  "engine_version": "0.2.0",
  "profile": "default-tech",
  "input_bytes": 95,
  "terms": [
    { "term": "ECONNREFUSED", "normalized": "econnrefused", "kind": "error_code",
      "score": 0.44186, "count": 1, "spans": [{ "start": 20, "end": 32 }] },
    { "term": "retryWithBackoff()", "normalized": "retrywithbackoff()", "kind": "function_symbol",
      "score": 0.428571, "count": 1, "spans": [{ "start": 41, "end": 59 }] },
    { "term": "CVE-2026-18421", "normalized": "cve-2026-18421", "kind": "cve_id",
      "score": 0.4, "count": 1, "spans": [{ "start": 79, "end": 93 }] },
    { "term": "RFC-9110", "normalized": "rfc-9110", "kind": "standard_id",
      "score": 0.392713, "count": 1, "spans": [{ "start": 66, "end": 74 }] }
  ],
  "metadata_tags": ["econnrefused", "retrywithbackoff()", "cve-2026-18421", "rfc-9110"]
}
```

### Errors

`ScrateeError` is `#[non_exhaustive]`:

| Variant | When |
|---|---|
| `InvalidProfile(String)` | The TOML fails to parse, has unknown or missing keys, or fails validation. Validation rejects an empty name, zero length limits, `min_acronym_len > max_acronym_len`, a negative or non-finite weight or boost, a `saturation_k` that is not greater than 0, and malformed `[error_codes]` entries. |
| `UnknownProfile(String)` | `Profile::builtin` is given a name other than `default-tech` or `logs`. |
| `Pattern(regex::Error)` | A built-in regex fails to compile. This would be a bug, and the tests rule it out. |

`Result<T>` is an alias for `std::result::Result<T, ScrateeError>`.

## Profiles

Two profiles are embedded. These are the only ones SCRATEE ships (ADR-008):

| Name | File | Used for |
|---|---|---|
| `default-tech` | `profiles/default-tech.toml` | Markdown, text and PDF |
| `logs` | `profiles/logs.toml` | Normalized CI/CD, build and platform logs (via `scratee-log`) |

Profile TOML schema (every table is required except `[error_codes]`, and
unknown keys are rejected):

```toml
name = "my-profile"
version = "0.2.0"

[limits]            # counted in characters
min_identifier_len = 3
min_acronym_len = 2
max_acronym_len = 6

[kind_weights]      # finite, >= 0
cve_id = 1.00
standard_id = 0.97
error_code = 0.95
function_symbol = 0.90
identifier = 0.80
acronym = 0.70

[context_boosts]    # finite, >= 0
heading = 1.35
inline_code = 1.25
code_fence = 1.05
body = 1.00

[scoring]
saturation_k = 1.5  # finite, > 0

[stopwords]
acronyms = ["THE", "TODO"]       # compared uppercase
identifiers = ["true", "null"]   # compared lowercase

[error_codes]       # optional
exact = ["SIGKILL", "OOMKilled"]     # case-sensitive, no whitespace
digit_prefixes = ["TS", "CS"]        # uppercase letters + exactly 4 or 5 digits
pascal_suffixes = ["Error"]          # e.g. TypeError
```

## Guarantees and design constraints

- **Exact byte spans.** For every span the crate produces,
  `&input[span.start..span.end]` is the token. Both offsets fall on `char`
  boundaries, including in multi-byte UTF-8 input (`é`, `—`, `🚀`).
  Lowercasing `input[span]` with ASCII rules always gives `term.normalized`,
  after removing the dots of a dotted acronym (`R.A.M` → `ram`).
- **Deterministic.** The same `(input, profile)` always gives the same output.
  Aggregation uses `BTreeMap` and `BTreeSet`, never hash order, and scores
  are rounded to 6 decimal places so platform differences in `ln` cannot
  change the output.
- **Synchronous and side-effect free.** The crate does no I/O, network calls,
  threads, async work or logging.
- **Panic-free library code.** `src/` contains no `.unwrap()` or `.expect()`.
- **ASCII matchers.** Patterns use `[0-9]` and `[A-Za-z]`, never Unicode
  classes.
- **Prose filtering.** A `PascalCase` identifier needs at least two uppercase
  letters, so sentence starts like `However` are never identifiers. Plural
  acronyms (`APIs`, `URLs`) are rejected, and stopwords filter boilerplate
  such as `TODO` and `README`.
- **Skipped Markdown.** HTML comments, reference-link definitions, inline
  link destinations, bare `http(s)://` URLs, mdBook `{{#include}}` lines in
  fences, and `U+XXXX` code points produce no tokens.

## Development

```bash
cargo test -p scratee-core
cargo bench -p scratee-core          # Criterion: 2 KB / 20 KB / 200 KB throughput
cargo run -p scratee-core --example extract -- fixtures/sample-doc.md
cargo run -p scratee-core --example tokenize -- fixtures/sample-doc.md
```
