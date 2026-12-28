# SCRATEE

[![CI](https://github.com/scrapydev20/scratee/actions/workflows/ci.yml/badge.svg)](https://github.com/scrapydev20/scratee/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Live playground](https://img.shields.io/badge/playground-scratee.scrapydev20.com-22D3EE.svg)](https://scratee.scrapydev20.com)

**Deterministic, zero-AI technical term extraction in Rust.**

SCRATEE pulls exact technical identifiers out of text across 11 precedence-ordered
kinds: CVE and advisory IDs, protocol and standard IDs, error codes,
infrastructure states, network protocols, function symbols, config keys, CLI
flags, code identifiers, acronyms and technical phrases. Every term comes back
typed, scored (`score` and `signal_score`) and ranked, with UTF-8 byte spans
that slice straight back into the text, optional configurable noise filtering
(`FilterConfig`), and a compile-time deterministic remediation catalog. The same
input always produces the same bytes of output.

One pure Rust core runs everywhere, locally: a CLI, an interactive TUI,
WebAssembly in the browser, a stateless HTTP API, and an MCP server for AI
coding agents. It reads Markdown, plain text, PDFs with a text layer, and
CI/CD or platform logs. Nothing is sent anywhere.

[Try it in the browser](https://scratee.scrapydev20.com) (runs in WebAssembly,
0 bytes uploaded) · [Docs](https://scratee.scrapydev20.com/docs.html) ·
[WASM Guide](https://scratee.scrapydev20.com/wasm.html) ·
[Releases](https://github.com/scrapydev20/scratee/releases)

## 30-second demo: a failed CI build

The fastest way to see it work is a noisy build log. Grab the playground's
sample (or use your own):

```bash
curl -fsSLO https://scratee.scrapydev20.com/samples/build.log
```

**Before:** 38 lines of ANSI colors, health checks, NDJSON log drains,
timestamps and commit SHAs. A few of them:

```text
2026-12-13T17:52:09.875Z ./src/lib/payments.ts:42:7 \x1b[31mType error\x1b[39m: TS2322: Type 'string | undefined' is not ...
2026-12-13T17:53:11.502Z \x1b[36mINFO\x1b[0m GET /api/health 200 in 2ms
{"timestamp":"2026-12-13T17:53:12.441Z","level":"error","message":"fetch failed: ERR_CONNECTION_RESET","trace_id":"4bf92f35..."}
Dec 13 17:54:02 ip-10-0-3-7 kubelet[1123]: Container api in pod checkout-7d9f8 was \x1b[1mOOMKilled\x1b[0m (exit code 137, signal SIGKILL)
Exception in thread "main" java.lang.NullPointerException at com.acme.billing.InvoiceService.render(InvoiceService.java:88)
```

**After:** keep only failure lines plus 3 lines of context around each,
strip the noise, and rank what is left. In a terminal you get a compact
table:

```text
$ scratee extract build.log --focus-failures --top-k 10
scratee 0.2.1 · build.log · logs · 25 of 38 lines · 10 terms

 #  term                  kind        score  count
 1  CrashLoopBackOff      error_code  0.667      1
 2  ECONNREFUSED          error_code  0.667      1
 3  ERR_CONNECTION_RESET  error_code  0.667      1
 4  ETIMEDOUT             error_code  0.667      1
 5  NullPointerException  error_code  0.667      1
 6  OOMKilled             error_code  0.667      1
 7  SIGKILL               error_code  0.667      1
 8  TS2322                error_code  0.667      1
 9  TypeError             error_code  0.667      1
10  CVE-2026-18421        cve_id      0.559      1

pass --json to pipe or -o result.json to export
```

Piped, or with `--json`, `--pretty` or `-o result.json`, the same run is
JSON:

```jsonc
// Abridged: each term also carries "normalized", "score", "count" and byte "spans".
{
  "format": "log",
  "total_lines": 38,
  "processed_lines": 25,
  "json_lines_detected": 3,
  "ansi_stripped": true,
  "terms": [
    { "term": "CrashLoopBackOff",     "kind": "error_code", "lines": [35] },
    { "term": "ECONNREFUSED",         "kind": "error_code", "lines": [26] },
    { "term": "ERR_CONNECTION_RESET", "kind": "error_code", "lines": [25] },
    { "term": "ETIMEDOUT",            "kind": "error_code", "lines": [26] },
    { "term": "NullPointerException", "kind": "error_code", "lines": [36] },
    { "term": "OOMKilled",            "kind": "error_code", "lines": [34] },
    { "term": "SIGKILL",              "kind": "error_code", "lines": [34] },
    { "term": "TS2322",               "kind": "error_code", "lines": [17] },
    { "term": "TypeError",            "kind": "error_code", "lines": [25] },
    { "term": "CVE-2026-18421",       "kind": "cve_id",     "lines": [37] }
  ]
}
```

Error codes and terms on failure lines rank above identifiers that only
repeat in the surrounding context, so a single root cause comes first.

The same log, three ways:

| | `grep -iE "err\|fail" build.log` | Paste the log into an LLM | `scratee extract build.log --focus-failures` |
|---|---|---|---|
| Output | 7 raw lines, ANSI codes and JSON envelopes included | Free-form prose | Typed, ranked terms with line numbers and byte spans, as JSON |
| On this sample | Misses the `OOMKilled` / `SIGKILL` line and the `NullPointerException` line | Depends on the model and the prompt | 10 terms, including `TS2322`, `OOMKilled` and `NullPointerException` |
| Same answer every run | Yes | No | Yes, byte for byte |
| Log leaves your machine | No | Yes, all of it | No |
| Cost per run | None | Tokens plus a network round trip | None, runs offline |
| Feed it to a script or agent | Hard: unstructured lines | Hard: prose | Easy: JSON or JSONL |

In CI, run it only when a job fails:

```yaml
- name: Summarize the failure
  if: failure()
  run: scratee extract build.log --focus-failures --top-k 20 -o triage.json
```

## Install

| Method | Command |
|---|---|
| Cargo (Rust 1.100+) | `cargo install scratee` (CLI), `cargo install scratee-tui` (TUI), `cargo install scratee-mcp` (MCP server) |
| macOS / Linux, prebuilt | `curl -fsSL https://scratee.scrapydev20.com/install.sh \| sh` |
| Windows (PowerShell), prebuilt | `irm https://scratee.scrapydev20.com/install.ps1 \| iex` |
| Manual download | Archives on [GitHub Releases](https://github.com/scrapydev20/scratee/releases) |

The install scripts download the archive for your platform from this
repository's GitHub Releases, check it against the release's
`SHA256SUMS.txt`, and install `scratee` and `scratee-mcp` into
`~/.local/bin` (or `%LOCALAPPDATA%\scratee\bin`). Set `SCRATEE_VERSION=v0.2.1`
to pin a release and `SCRATEE_INSTALL_DIR` to choose the directory. They
never ask for `sudo`.

Prebuilt targets: `x86_64-unknown-linux-gnu` (glibc 2.35+),
`aarch64-apple-darwin`, `x86_64-apple-darwin` and `x86_64-pc-windows-msvc`.
Anything else, including musl and Linux on ARM, works with `cargo install`.

## Beyond logs: the full engine

Logs are one input. The same core extracts terms from Markdown specs, PDF
whitepapers and plain text, and serves them to agents and pipelines:

```bash
scratee extract ./docs/spec.md --top-k 25 --pretty      # Markdown or text
scratee extract ./whitepaper.pdf --top-k 25 -o pdf.json # PDF: per-page terms plus a document summary
scratee extract ./docs --jsonl > terms.jsonl            # a folder, one JSON object per file, sorted paths
```

```text
$ echo 'Patch CVE-2024-3094 before the EIP-1559 rollout; retry on `ECONNREFUSED` via `retryWithBackoff()`.' > note.md
$ scratee extract note.md
scratee 0.2.1 · note.md · default-tech · 1 line · 4 terms

#  term                kind             score  count
1  ECONNREFUSED        error_code       0.442      1
2  retryWithBackoff()  function_symbol  0.429      1
3  CVE-2024-3094       cve_id           0.400      1
4  EIP-1559            standard_id      0.393      1

pass --json to pipe or -o result.json to export
```

Inline code ranks first because its context boost is higher than prose.
`EIP-1559` is a `standard_id`, never a `cve_id`: protocol standards are not
vulnerabilities.

### What gets extracted

Each token is tested against 11 matchers in strict precedence order, and the
first match wins:

| Order | Kind | Examples |
|---|---|---|
| 1 | `cve_id` | `CVE-2026-18421`, `CWE-79`, `GHSA-jfh8-c2jp-5v3q`, `OSV-2023-1234`, `RUSTSEC-2024-0384` |
| 2 | `standard_id` | `EIP-1559`, `EIP-8037`, `ERC-20`, `RFC-9110`, `RFC 9110`, `PKCS#11` |
| 3 | `error_code` | `E0382`, `ERR_CONNECTION_RESET`, `HTTP_429`, `ECONNREFUSED`, `SIGKILL`, `TS2322`, `TypeError`, `SQLSTATE 23505`, `ORA-00942`, `DEADLINE_EXCEEDED`, `exitCode=137`, `502` |
| 4 | `infra_state` | `CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `FailedScheduling`, `CreateContainerConfigError`, `NodeNotReady`, `Evicted` |
| 5 | `protocol` | `TLSv1.3`, `mTLS`, `QUIC`, `gRPC`, `HTTP/2.0`, `HTTP/3`, `BGP`, `DNSSEC` |
| 6 | `function_symbol` | `parseFlow()`, `pkg.method()`, `std::mem::drop`, `tokio::sync::RwLock`, `psycopg2.errors.UniqueViolation` |
| 7 | `config_key` | `net.ipv4.tcp_keepalive_time`, `@org/pkg` |
| 8 | `cli_flag` | `--release`, `--locked`, `-Xmx4g` |
| 9 | `identifier` | `snake_case`, `camelCase`, `PascalCase`, `SCREAMING_SNAKE_CASE`, `payment-worker`, `fsync` |
| 10 | `acronym` | `RAG`, `BM25`, `TLS`, `2FA` (2 to 6 uppercase letters or digits, minus stopwords such as `FILTER`, `STATUS` and Roman numerals), and dotted forms such as `R.A.M.`, which merge with `RAM` |
| 11 | `technical_phrase` | `connection pool`, `upstream timed out`, `WAL segment`, `No space left on device` |

The tokenizer is Markdown-aware and never copies or rewrites the input.
Headings, inline code and fenced code score higher than prose. HTML comments,
link URLs and reference definitions are skipped, and ordinary capitalized
words such as `However` or `Linux` are ignored. So are shouted header words
(`SMART`, `REPORT`) and author initials such as `J.R.`.

Each extracted term reports both `score` (document-normalized rank in `[0, 1]`)
and `signal_score` (intrinsic specificity score in `[0, 1]` based on kind and
structure).

Two profiles are embedded and set weights, boosts, limits and stopwords:
[`default-tech`](crates/scratee-core/profiles/default-tech.toml) for documents
and [`logs`](crates/scratee-core/profiles/logs.toml) for logs. Pass a built-in
name or your own TOML file with `--profile`.

### Configurable noise filtering (`FilterConfig`)

`scratee-core` applies a linear-time `FilterConfig` policy by default to drop
high-cardinality noise before scoring:

- `filter_temporal_and_metrics` (`true`): drops ISO timestamps, dates, durations (`1.4ms`), sizes (`45.2MB`) and percentages (`99.9%`).
- `filter_ephemeral_ids` (`true`): drops UUIDs, ULIDs, trace/container IDs, bare Git SHAs, JWTs (`eyJ...`), Base64 blobs, hex memory addresses and URL query tokens.
- `filter_high_entropy` (`true`): rejects random-looking alphanumeric strings using Shannon entropy.
- `normalize_k8s_pod_suffixes` (`true`): canonicalizes Kubernetes ReplicaSet/Pod hashes back to their workload prefix (`payment-worker-7f9b8c6d5-x9k2p` -> `payment-worker`) with exact UTF-8 byte spans.
- `filter_boilerplate` (`true`): drops standalone log levels (`INFO`, `WARN`), isolated HTTP verbs (`GET`, `POST`) and probe paths (`/healthz`, `/readyz`).
- `include_network_addresses` (`false`): filters bare IP/MAC addresses and `ip:port` tokens unless opted in.

Pass `FilterConfig::disabled()` (or toggle individual flags) via
`Extractor::with_filter_config` in Rust or `extract_with_options` /
`extract_log_with_options` in WebAssembly to inspect raw unfiltered tokens.

### Deterministic remediation hints

`scratee-core` embeds a zero-I/O static remediation catalog mapping recognized
error codes, Kubernetes states, POSIX/filesystem errors, PostgreSQL `SQLSTATE`
codes and HTTP failures to a `RemediationHint` (`cause`, `fix`, and optional
`verify_cmd`). Call `scratee_core::lookup_remediation(term, kind)` or
`collect_remediations(...)` in Rust, or `lookup_remediation` /
`includeFixes = true` in WebAssembly.

### Spans you can trust

For Markdown and text, every span satisfies `input[start..end]` equals the
term, on the original bytes, including in multi-byte UTF-8 text such as
`café`, `東京` or `🚀`. (A dotted acronym's span covers `R.A.M`, while its
`normalized` tag is `ram`.) Logs and PDFs are normalized first (ANSI codes,
IDs, JSON keys and syslog or logcat framing removed; PDF hyphenation and
LaTeX small caps such as `O NGARO` rejoined), and their spans index that
normalized text, which the adapters return. Log terms also list their
1-indexed `lines` in the original file, and PDF terms list their pages.

The libraries always return every span. The CLI and MCP server list the
first 5 per term by default, keep the exact `count`, and mark capped terms
with `"spans_truncated": true`; pass `--all-spans` (CLI) or
`"all_spans": true` (MCP) for the full list.

## Workspace crates

Every surface wraps the same `scratee-core` `Extractor`, so they all return
the same JSON for the same input.

| Crate | Install / use | Downloads | What it is |
|---|---|---|---|
| [`scratee-core`](crates/scratee-core) | `cargo add scratee-core` | [![crates.io](https://img.shields.io/crates/d/scratee-core.svg)](https://crates.io/crates/scratee-core) | The engine: Markdown-aware tokenizer, 11 ordered matchers, `FilterConfig` noise filtering, deterministic scoring (`score` + `signal_score`), static remediation catalog, and byte spans. Synchronous, with no I/O, network, async runtime or logging. |
| [`scratee-log`](crates/scratee-log) | `cargo add scratee-log` | [![crates.io](https://img.shields.io/crates/d/scratee-log.svg)](https://crates.io/crates/scratee-log) | Log adapter: strips ANSI codes, timestamps, syslog and Android logcat framing, UUIDs, URLs and hex IDs, unwraps NDJSON (Splunk, Vercel, Cloudflare, Datadog, Docker), keeps failure windows, ranks root causes above repeated context, and runs the `logs` profile. Compiles to `wasm32`. |
| [`scratee-pdf`](crates/scratee-pdf) | `cargo add scratee-pdf` | [![crates.io](https://img.shields.io/crates/d/scratee-pdf.svg)](https://crates.io/crates/scratee-pdf) | PDF adapter: reads page text with the pure-Rust `lopdf` parser, normalizes it (including LaTeX small caps), and extracts terms per page plus a document summary. Flags scanned PDFs instead of guessing. |
| [`scratee`](crates/scratee-cli) (in `crates/scratee-cli`) | `cargo install scratee` | [![crates.io](https://img.shields.io/crates/d/scratee.svg)](https://crates.io/crates/scratee) | The `scratee` CLI for terminals and CI: files or folders in; a compact table on a terminal, JSON or JSONL when piped or written with `-o`. |
| [`scratee-tui`](crates/scratee-tui) | `cargo install scratee-tui` | [![crates.io](https://img.shields.io/crates/d/scratee-tui.svg)](https://crates.io/crates/scratee-tui) | Interactive terminal explorer: ranked terms beside their highlighted source context, filtering, focus-failures toggling for logs, comparison against a passing run (`--baseline`), and JSON export. |
| [`scratee-mcp`](crates/scratee-mcp) | `cargo install scratee-mcp` | [![crates.io](https://img.shields.io/crates/d/scratee-mcp.svg)](https://crates.io/crates/scratee-mcp) | Local MCP server over `stdio` with `extract_text`, `extract_file` and `engine_info` tools, for Claude Code, Cursor and other agents. |
| [`scratee-api`](crates/scratee-api) | [`Dockerfile`](Dockerfile) (not on crates.io) | n/a | Thin, stateless Axum HTTP API: `GET /health`, `POST /v1/extract`, `/v1/extract/log`, `/v1/extract/pdf`. Never logs request bodies or terms. |
| [`scratee-wasm`](crates/scratee-wasm) | Built with `wasm-pack` (not on crates.io) | n/a | WebAssembly bindings that power the [live playground](https://scratee.scrapydev20.com) ([`apps/web`](apps/web)) and the VS Code extension ([`apps/vscode-ext`](apps/vscode-ext)). |

Each crate's README documents its API, limits and error cases.

### Library

```rust
let extractor = scratee_core::Extractor::default_tech()?; // build once, reuse
let input = "Retry on `ECONNREFUSED` via `retryWithBackoff()`.";
let result = extractor.extract(input);
for term in &result.terms {
    for span in &term.spans {
        // (Dotted acronyms such as `R.A.M` also drop their dots: `ram`.)
        assert_eq!(input[span.start..span.end].to_ascii_lowercase(), term.normalized);
    }
}

// Logs: the `logs` profile, with each term's input lines.
let logs = scratee_core::Extractor::logs()?;
let options = scratee_log::LogOptions { focus_failures: true, top_k: Some(10) };
let log = scratee_log::extract_log_file(&logs, std::path::Path::new("build.log"), options)?;

// PDFs: per-page terms plus a deduplicated document summary.
let pdf = scratee_pdf::extract_pdf_file(std::path::Path::new("spec.pdf"), &extractor, Some(10))?;

// Static deterministic remediation lookup (zero I/O, zero LLM calls).
if let Some(hint) = scratee_core::lookup_remediation("OOMKilled", scratee_core::TermKind::InfraState) {
    println!("{} -> {}", hint.cause, hint.fix);
}
```

### MCP server

```bash
claude mcp add scratee -- "$(which scratee-mcp)"
```

Cursor and other clients take the same shape in their `mcp.json`:
`{ "mcpServers": { "scratee": { "command": "/absolute/path/to/scratee-mcp" } } }`.
See [`crates/scratee-mcp`](crates/scratee-mcp) for tool arguments and limits.

### HTTP API

```bash
docker build -t scratee-api . && docker run --rm -p 3000:3000 scratee-api

curl -s localhost:3000/v1/extract/log -H 'content-type: application/json' \
  -d '{"text": "ERROR upstream ERR_CONNECTION_RESET", "top_k": 10, "focus_failures": true}'
```

Bodies are capped at 2 MB (`/v1/extract`), 5 MB (`/v1/extract/log`) and
10 MB (`/v1/extract/pdf`). There is no authentication, so put it behind your
own gateway if you expose it. See [`crates/scratee-api`](crates/scratee-api).

## What SCRATEE is not

Knowing the boundaries tells you where it fits:

- **Not an LLM.** No inference, embeddings, generated summaries or
  definitions. It finds the terms; deciding what they mean is up to you or
  your agent.
- **No network calls.** The core, the adapters, the CLI, the TUI, the WASM
  module and the MCP server never open a connection. The HTTP API only answers
  requests.
- **Not an AST parser.** It reads text, not syntax trees. Every `::` path is a
  `function_symbol`, including enum variants and types, and code pulled in by
  mdBook `{{#include}}` is never read.
- **Not a dependency scanner (SCA).** It extracts the CVE IDs that appear in
  your text. It does not read lockfiles, resolve dependency trees, or tell you
  whether you are affected.
- **Not a log platform.** No storage, search, retention or alerting. It turns
  one log into a short, structured list.
- **No OCR and no DOCX.** Input is UTF-8 Markdown or text, logs, or PDFs with
  a text layer. Scanned PDFs are reported as `is_likely_scanned`.

## Performance and known limitations

On the `rust-lang/book` `src/` folder (112 files, 1.22 MB) on a laptop with an
i7-11370H, the CLI processes the whole book in about 75 to 130 ms, and
`extract` runs at about 37 to 42 MB/s on typical Markdown (about 30 MB/s on
code-heavy input). Cost grows linearly with input size. Details and raw
numbers are in [BENCHMARK.md](BENCHMARK.md).

Known rough edges, also covered in BENCHMARK.md:

- `String::new` and `String::new()` count as separate terms.
- Some ordinary uppercase words become acronyms, such as SQL keywords.
- Ranking is per document, so frequently repeated example names rank highly.
- PDFs whose text is drawn one glyph at a time (some Chromium and Skia
  exports) come out letter-spaced and yield few or no terms.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench -p scratee-core          # Criterion: 2 KB, 20 KB and 200 KB inputs
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the rules that keep output
deterministic, and [SECURITY.md](SECURITY.md) to report a vulnerability.
Design background lives in [`spec.md`](spec.md) and
[`design-decisions.md`](design-decisions.md) (architecture decision records).

Questions or feedback? Open an issue on GitHub, DM
[@ashutoshrana_20 on X](https://x.com/ashutoshrana_20), or reach out on
[Instagram (@scrapydev20)](https://www.instagram.com/scrapydev20/).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
