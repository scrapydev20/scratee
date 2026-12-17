# Claude Code Instructions (`CLAUDE.md`)

You are the primary builder for **SCRATEE v1**. Read `spec.md`, `design-decisions.md`, and `skills.md` before writing code.

## Non-Negotiable Rules
1. Follow the locked v1 scope in `spec.md`. Do NOT add an HTTP server, async runtime, logging, or extra domain profiles to `scratee-core` or `scratee-cli`; the only profiles are `default-tech` and `logs` (see ADR-008, which keeps log normalization in `crates/scratee-log`). HTTP and async dependencies (`axum`, `tokio`, `tower-http`) are allowed **only** in `crates/scratee-api` (see ADR-005), which must stay a thin, stateless wrapper that never logs request bodies or extracted terms.
2. Build **one milestone at a time**. Do not jump ahead until the current milestone compiles and passes `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
3. Every `Span { start, end }` MUST index directly into the original input `&str` without offset drift, including on multi-byte UTF-8 text.
4. No `.unwrap()` or `.expect()` in `crates/scratee-core/src/` (tests are fine).

## Strict Build Order
1. **Milestone 1 (`tokenizer.rs`)**:
   - Implement `crates/scratee-core/src/lib.rs`, `error.rs`, `types.rs`, and `tokenizer.rs`.
   - Track `TokenContext` (`Heading`, `InlineCode`, `CodeFence`, `Body`) while preserving exact original UTF-8 byte offsets.
   - Write comprehensive unit tests covering headings, backticks, fenced code blocks, punctuation boundaries, and multi-byte UTF-8 characters.
   - Run `cargo test -p scratee-core` and confirm green.

2. **Milestone 2 (`profile.rs`, `matchers.rs`, `scorer.rs`)**:
   - Load `crates/scratee-core/profiles/default-tech.toml` (with `include_str!` default).
   - Implement the 6 ordered matchers (`CveId`, `StandardId`, `ErrorCode`, `FunctionSymbol`, `Identifier`, `Acronym`).
   - Filter common sentence-start capitalized words so normal prose is not misclassified as `PascalCase`.
   - Implement deterministic scoring and sorting (`score` desc via `f64::total_cmp`, then `term` asc).
   - Write integration tests against `fixtures/sample-doc.md`.
   - Run `cargo test -p scratee-core` and `cargo clippy --workspace --all-targets -- -D warnings`.

3. **Milestone 3 (`scratee-cli`)**:
   - Implement `crates/scratee-cli/src/main.rs` with `clap` derive: `scratee extract <PATH> [--profile] [--top-k] [--pretty] [--jsonl]`.
   - Walk directories deterministically (sort paths lexicographically).
   - Test on `./fixtures/sample-doc.md` and verify JSON output.

4. **Milestone 4 (`benches/extract_bench.rs`)**:
   - Add Criterion benchmarks in `crates/scratee-core/benches/extract_bench.rs` measuring throughput (MB/s) on 2 KB, 20 KB, and 200 KB inputs.
   - Run `cargo bench -p scratee-core`.

5. **Milestone 5 (`scratee-api`, per amended ADR-005)**:
   - `crates/scratee-api`: `GET /health` and `POST /v1/extract` (`{ "text", "top_k"? }` → `ExtractionResult`).
   - Build `Extractor::default_tech()` once, share it as `Arc<Extractor>` via Axum `State`, and run extraction in `tokio::task::spawn_blocking`.
   - Enforce a 2 MB body limit (`DefaultBodyLimit::max`), shut down gracefully on Ctrl+C / SIGTERM, and bind `0.0.0.0:${PORT:-3000}`.
   - Integration tests use `tower::ServiceExt::oneshot`. The `Dockerfile` lives at the repo root.
   - Do not add auth, rate limiting, persistence, or logging of request data without a new ADR.

## Verification Loop
Before finishing any task, always run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
