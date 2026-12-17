# Gemini 4 Neon Audit & Benchmark Guide (`GEMINI.md`)

Use Gemini 4 Neon (with `high` or `xhigh` thinking) as the **adversarial reviewer and corpus analyst** after each milestone compiles.

## Audit Checklist (Paste `crates/scratee-core/src/*` + sample output)

### 1. Byte-Offset & UTF-8 Drift Audit
- Verify `tokenizer.rs` never constructs a modified string and computes offsets on the modified buffer.
- Check edge cases:
  - Windows CRLF (`
`) vs Unix LF (`
`)
  - Multi-byte UTF-8 before identifiers (em dashes, arrows `→`, accented characters, emoji)
  - Nested or unclosed backticks and code fences (`` ```rust `` ... EOF without closing fence)
  - Identifiers adjacent to Markdown links (`[PutObject](https://...)`), bold (`**state_root**`), or punctuation (`parseFlow(),`).

### 2. Matcher Precision & False-Positive Audit
- Inspect JSON output from running `scratee extract` on a real public docs folder (e.g., 50+ pages of the Rust Book or Axum docs).
- Flag the top 10 false positives (e.g., `TODO`, `NOTE`, `README`, `HTTP`, sentence-start words like `Because`, `However`).
- Recommend minimal, surgical regex or stopword adjustments to `crates/scratee-core/profiles/default-tech.toml` without over-engineering.

### 3. Determinism & Performance Audit
- Verify no `HashMap` iteration order leaks into `terms`, `spans`, or `metadata_tags`.
- Check all regexes for catastrophic backtracking or unnecessary re-compilation inside loops.
- Suggest worst-case adversarial inputs for `crates/scratee-core/benches/extract_bench.rs` (e.g., giant minified JSON inside a code block, 100 KB line with no spaces).
