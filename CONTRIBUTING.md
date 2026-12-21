# Contributing to SCRATEE

Thanks for helping. Bug reports, new log fixtures, extra identifier patterns
and docs fixes are all welcome. Issues labeled
[`good first issue`](https://github.com/scrapydev20/scratee/labels/good%20first%20issue)
are small and scoped, and a good place to start.

## Set up

You need Rust 1.100 or newer (the workspace uses edition 2024):

```bash
git clone https://github.com/scrapydev20/scratee
cd scratee
cargo build --workspace
cargo test --workspace
```

Try your change end to end with the CLI:

```bash
cargo run -p scratee -- extract fixtures/sample-doc.md --top-k 10 --pretty
cargo run -p scratee -- extract crates/scratee-log/tests/fixtures/ci-failure.log --focus-failures --pretty
```

## Before you open a pull request

Run the same three checks CI runs. All three must pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Rules the code relies on

- **No `.unwrap()` or `.expect()` outside tests.** Return a `Result` and use
  the crate's error type (`ScrateeError`, `ScrateeLogError`,
  `ScrateePdfError`). Tests, examples and benches may unwrap.
- **Spans index the input exactly.** Every `Span { start, end }` must satisfy
  `&input[start..end] == term` on the original UTF-8 bytes (for logs and
  PDFs, on the normalized text the adapter returns). Add a test with
  multi-byte text such as `café`, `東京` or `🚀` when you touch the tokenizer,
  a matcher or a normalizer.
- **Output is deterministic.** The same input and profile must give the same
  bytes on every run and platform. Iterate in a defined order (`BTreeMap`,
  sorted `Vec`), never `HashMap` order, and sort with `f64::total_cmp`.
- **`scratee-core` stays pure.** No async, network, file I/O, logging
  (`println!`, `eprintln!`, `log`, `tracing`) or new heavy dependencies.
  Format-specific code belongs in `scratee-log` or `scratee-pdf`; HTTP and
  async code only in `scratee-api` and `scratee-mcp`; terminal UI code
  (`ratatui`, `crossterm`) only in `scratee-tui`.
- **Two profiles.** Only `default-tech` and `logs` ship
  ([ADR-008](design-decisions.md)). Tune them in
  `crates/scratee-core/profiles/` rather than adding a third.
- **Nothing logs user data.** The API, MCP server and CLI never write
  document text, extracted terms or file contents to logs or error messages.

## Common changes

| Change | Where | Test it in |
|---|---|---|
| A new identifier pattern | `crates/scratee-core/src/matchers.rs` | the unit tests at the bottom of that file |
| A stopword or an exact error code | `crates/scratee-core/profiles/*.toml` | `crates/scratee-core/src/profile.rs` tests |
| Log noise (timestamps, IDs, JSON fields) | `crates/scratee-log/src/normalize.rs` | `crates/scratee-log/tests/log_extraction.rs` |
| A new CI log fixture | `crates/scratee-log/tests/fixtures/` | `crates/scratee-log/tests/log_extraction.rs` |
| PDF text handling | `crates/scratee-pdf/src/` | `crates/scratee-pdf/tests/pdf_edge_cases.rs` |

Fixtures must be synthetic. Never commit real CI logs, internal hostnames,
tokens or customer data; replace them with values like `acme`,
`octocat` and `10.0.3.7`.

### The web playground and VS Code extension

`apps/web/wasm/` and `apps/vscode-ext/wasm/` hold compiled `scratee-wasm`
builds. If your change affects extraction output, rebuild them so the
playground matches the CLI (needs `wasm-pack` and the
`wasm32-unknown-unknown` target):

```bash
sh apps/web/build-wasm.sh
sh apps/vscode-ext/scripts/build-wasm.sh
```

If you can't rebuild, say so in the pull request and a maintainer will.

## Pull requests

- Keep each pull request to one change, with tests.
- Explain what changes in the output, ideally with a before/after snippet of
  `scratee extract` JSON.
- Update the crate README if you change a public API, a CLI flag, an HTTP
  route or an MCP tool.

## License

SCRATEE is dual licensed under MIT or Apache-2.0. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in the work
by you, as defined in the Apache-2.0 license, shall be dual licensed as
above, without any additional terms or conditions.
