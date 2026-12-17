# SCRATEE Engineering Standards (`skills.md`)

These rules apply to all code written in this workspace, whether authored by hand or by AI coding agents.

## Rust Standards
- **Toolchain:** Rust 1.100+ (Edition 2024).
- **No panics in `scratee-core`:** Never use `.unwrap()` or `.expect()` in non-test code inside `crates/scratee-core/src/`. Return `Result<T, TeeError>` using `thiserror`.
- **UTF-8 safety:** Never slice a `&str` using arithmetic offsets derived from char counts. Always use `char_indices()` or `regex::Match::start()` / `end()`.
- **Determinism:** Never iterate over a `HashMap` or `HashSet` to produce output ordering without sorting explicitly afterward (or use `BTreeMap` / `BTreeSet`).
- **Regex compilation:** Compile all `Regex` instances once (using `std::sync::OnceLock` or stored inside the compiled `Extractor` struct), never inside a per-token loop.
- **Zero warnings:** Code must pass `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check`.

## Testing Rules
- Every module (`tokenizer`, `matchers`, `scorer`, `profile`) must have focused unit tests.
- Include at least one property/invariant test asserting that for every `ExtractedTerm` and every `Span`:
  1. `input.is_char_boundary(span.start)` and `input.is_char_boundary(span.end)`
  2. `&input[span.start..span.end]` is non-empty and matches the extracted raw token
  3. Running `extract()` twice on the same input yields `result_1 == result_2`
- Always test against multi-byte UTF-8 input (`fixtures/sample-doc.md`).

## Scope Discipline
- Do NOT add `tokio`, `axum`, `reqwest`, `tracing`, or database crates to `scratee-core` or `scratee-cli`. `axum`, `tokio`, and `tower-http` are allowed only in `crates/scratee-api` (ADR-005).
- Do NOT add new profiles beyond `crates/scratee-core/profiles/default-tech.toml`.
- Every coding session must end with green `cargo test --workspace`.
