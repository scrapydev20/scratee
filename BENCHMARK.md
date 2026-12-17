# SCRATEE v1 Benchmark

Raw numbers from one machine, measured on 2026-12-08. They are a baseline,
not a guarantee: the machine is a laptop and run-to-run noise is visible below.

## Environment

| | |
|---|---|
| CPU | 11th Gen Intel Core i7-11370H @ 3.30 GHz (4 cores / 8 threads) |
| RAM | 15.8 GB |
| Disk | WD PC SN730 1 TB NVMe SSD |
| OS | Windows 11 Home 10.0.26300 |
| Rust | rustc 1.100.1 (20ddd0171 2026-11-25), x86_64-pc-windows-msvc, LLVM 23.1.5 |
| Build | `--release`, default Cargo release profile (no LTO, no `target-cpu`) |
| Criterion | 0.5 |
| scratee | 0.1.0 at commit `7341d6c` plus the Milestone 4 benchmark changes |

## Corpus

| | |
|---|---|
| Repository | https://github.com/rust-lang/book |
| Commit | `c976903459e37407cfa6964530ea3469957b3549` (2026-11-25, "Foreword update"), clean tree |
| Input | `src/` only: 112 `.md` files |
| Size | 1,221,420 bytes = **1.22 MB** (1.16 MiB) |

## End-to-end wall time (CLI)

```
scratee extract <rust-book>/src > /dev/null
```

The release binary was run directly, not through `cargo run`, with the OS file
cache warm. The time covers process start, the directory walk, reading 112 files,
extraction and JSON serialization (165 KB of output).

| Run set | min | median | max | Throughput (median) |
|---|---|---|---|---|
| 10 runs | 109.9 ms | 129.6 ms | 155.0 ms | 9.4 MB/s |
| 3 earlier runs, same binary | 72 ms | 74 ms | 77 ms | 16.5 MB/s |

The two sets differ by about 1.7× with no code change, which is laptop noise
(power and thermal state). Through `cargo run --release`, the same command
measured 3.8 s, almost all of it Cargo's startup and freshness check.

## Criterion (`cargo bench -p scratee-core`, baseline `m4`)

Inputs are generated deterministically in
[`crates/scratee-core/benches/extract_bench.rs`](crates/scratee-core/benches/extract_bench.rs).
"KB" means 1024 bytes. `markdown/*` is realistic technical Markdown (the
sample fixture plus numbered sections with prose, inline code, lists, links
and fences). `code_heavy/200KB` is the worst case: dense inline code, fences,
unmatched backtick runs, links, HTML comments and multi-byte text on almost
every line. Values are Criterion's point estimates.

| Benchmark | Input bytes | `extract` latency | `extract` MB/s | `tokenize` latency | `tokenize` MB/s |
|---|---|---|---|---|---|
| markdown/2KB | 2,048 | 51.3 µs | 40.0 | 14.0 µs | 146.1 |
| markdown/20KB | 20,480 | 555.0 µs | 36.9 | 155.9 µs | 131.4 |
| markdown/200KB | 204,800 | 4.92 ms | 41.6 | 1.58 ms | 129.4 |
| code_heavy/200KB | 204,800 | 6.86 ms | 29.8 | 1.31 ms | 156.3 |

- Throughput is flat from 2 KB to 200 KB, so cost grows linearly with input.
- Tokenizing is 25–35% of `extract` on Markdown and about 19% on code-heavy
  input. Classification and scoring dominate.
- An earlier run of the same code measured about 1.5–2× slower (for example,
  `extract` markdown/200KB at 9.17 ms). Compare against the baseline only under
  similar machine conditions.

## Top 20 extracted terms (whole corpus)

The CLI ranks terms per document. This table is a post-hoc aggregation of the
CLI's JSON output, ranked by total occurrences across all 112 files. "Docs" is
the number of files the term appears in.

| # | Term | Kind | Occurrences | Docs |
|---|---|---|---|---|
| 1 | `API` | acronym | 77 | 33 |
| 2 | `RefCell` | identifier | 69 | 7 |
| 3 | `ThreadPool` | identifier | 51 | 2 |
| 4 | `add_one` | identifier | 50 | 3 |
| 5 | `guessing_game` | identifier | 44 | 3 |
| 6 | `front_of_house` | identifier | 33 | 4 |
| 7 | `HTML` | acronym | 30 | 5 |
| 8 | `unwrap_or_else` | identifier | 29 | 3 |
| 9 | `add_to_waitlist` | identifier | 28 | 3 |
| 10 | `HTTP` | acronym | 27 | 4 |
| 11 | `eat_at_restaurant` | identifier | 27 | 3 |
| 12 | `thread::spawn` | function_symbol | 26 | 6 |
| 13 | `Config::build` | function_symbol | 25 | 3 |
| 14 | `TokenStream` | identifier | 25 | 1 |
| 15 | `File::open` | function_symbol | 22 | 1 |
| 16 | `MyBox` | identifier | 22 | 1 |
| 17 | `assert_eq` | identifier | 21 | 6 |
| 18 | `request_review` | identifier | 21 | 1 |
| 19 | `IP` | acronym | 20 | 3 |
| 20 | `page_title` | identifier | 20 | 2 |

Totals: 550 distinct terms and 2,313 occurrences. By kind, there are 1,449 identifier,
540 function_symbol, 317 acronym, 7 error_code and 0 cve_id occurrences.

## Five failure cases

Each case below was observed in this run's output.

### 1. Code listings behind mdBook includes are never seen

The book keeps most code in `listings/` and pulls it in with 707
`{{#include}}` / `{{#rustdoc_include}}` directives. `scratee-core` does no I/O and
the tokenizer skips directive lines, so none of that code is analysed. The
listings contain **24 distinct `E0xxx` compiler error codes**, but only the
**5** written directly in the `.md` files (`E0106`, `E0277`, `E0432`, `E0599`,
`E0752`) were extracted. Recall on a Markdown file's own text is fine; recall
on the book's actual code is poor.

### 2. Every `::` path is labelled `function_symbol`

`Coin::Quarter`, `Ordering::Greater`, `io::Error`, `std::io`, `Self::Item`,
`crate::front_of_house::hosting` and `IpAddrKind::V6` are enum variants, types
and modules, not functions. Many of the 208 distinct `function_symbol` terms
are like this. They also get the higher function weight (0.90 vs 0.80), which
pushes them up the ranking.

### 3. One symbol is split into several terms

- Paths with and without a call stay separate: `String::new` and `String::new()`,
  `Vec::new` and `Vec::new()`, `Default::default` and `Default::default()`.
- A call can also change the kind: `FnOnce` (identifier) and `FnOnce()`
  (function_symbol).
- Method calls keep the local variable name: `s.len()`, `rx.recv()`,
  `guess.trim()`, `self.most_stocked()`, `error.kind()`.

Counts are spread across these variants, and the terms carry example-specific
variable names.

### 4. Ordinary uppercase words become acronyms

| Term | Where it came from |
|---|---|
| `SELECT`, `FROM`, `WHERE` | `sql!(SELECT * FROM posts WHERE id=1)` |
| `PT`, `BR`, `FA` | language tags in the translations list |
| `ETAPS` | a conference name |
| `RUST` | a quoted example string |
| `KB` | a size unit in Cargo output |
| `DNT` | an HTTP header in a code sample |

The acronym matcher only checks shape (2–6 uppercase alphanumerics) and a
stopword list, so it has no way to reject these.

### 5. Frequency ranking favours tutorial example names

7 of the top 20 are names invented for exercises: `add_one`,
`guessing_game`, `front_of_house`, `add_to_waitlist`, `eat_at_restaurant`,
`request_review` and `page_title`. They are real identifiers, but they are not what
the book is about. Scoring is per document (frequency × kind × context) with
no corpus-level IDF, so a name repeated many times in one chapter outranks a
core concept mentioned once per chapter. `ThreadPool` (51 occurrences in 2
files) ranks above `HashMap` (13 occurrences).

## Reproduce

```bash
cargo bench -p scratee-core -- --save-baseline m4      # Criterion
cargo build --release -p scratee
time ./target/release/scratee extract /path/to/rust-book/src > /dev/null
```
