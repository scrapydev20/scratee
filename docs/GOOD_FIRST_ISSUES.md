# Good first issues (drafts)

Five small, real gaps found while preparing v0.1.0. Each section is ready to
paste into a new GitHub issue: the heading is the title, and the labels are
listed first. Every gap below was reproduced with `scratee` 0.1.0.

---

## 1. Classify OSV advisory IDs (`RUSTSEC-*`, `PYSEC-*`, `GO-*`) as `cve_id`

**Labels:** `good first issue`, `scratee-core`, `enhancement`

**Context.** Advisory IDs from the RustSec, PyPA and Go vulnerability
databases are dropped entirely today. This input:

```text
Advisories: RUSTSEC-2024-0336, PYSEC-2024-48, GO-2024-2687, CVE-2024-3094.
```

yields only `CVE-2024-3094`. The tokenizer already keeps all four IDs whole
(check with `cargo run -p scratee-core --example tokenize -- file.md`); only
the matcher is missing them.

**What to do.** In `crates/scratee-core/src/matchers.rs`:

1. Extend the `cve_id` regex in `Matchers::new()` with
   `RUSTSEC-[0-9]{4}-[0-9]{4}`, `PYSEC-[0-9]{4}-[0-9]+` and
   `GO-[0-9]{4}-[0-9]{4,}`.
2. Update the first-byte fast path in `is_cve_id()`. It currently allows only
   `C` and `G`, so `RUSTSEC` and `PYSEC` never reach the regex. Add `R` and
   `P`.
3. Add the new IDs to the `cve_ids()` unit test, plus negative cases such as
   `RUSTSEC-24-1` and `GO-1234`.
4. Update the `cve_id` row in the root `README.md` and the doc comments on
   `TermKind::CveId` (`types.rs`) and `is_cve_id()`.

**Done when** all three IDs come back as `cve_id`, `cargo test -p
scratee-core` passes, and `EIP-1559` is still a `standard_id`.

---

## 2. Recognize `PEP-N` and `BIP-N` as `standard_id`

**Labels:** `good first issue`, `scratee-core`, `enhancement`

**Context.** Python Enhancement Proposals and Bitcoin Improvement Proposals
are standards in the same sense as `EIP-1559` or `RFC-9110`, but today
`PEP-621` and `BIP-32` produce no term at all.

**What to do.** In `crates/scratee-core/src/matchers.rs`:

1. Add `PEP` and `BIP` to the `standard_id` regex
   (`^(?:EIP|ERC|RFC|PEP|BIP)-[0-9]{1,5}$`).
2. Update the first-byte fast path in `is_standard_id()`, which allows only
   `E` and `R` today: add `P` and `B`.
3. Extend the `standard_ids()` unit test, and add `PEP-621` to
   `eip_1559_is_not_cve_id_and_cve_2024_3094_is_cve_id()` or a sibling test.
4. Update the `standard_id` row in `README.md` and the doc comment on
   `TermKind::StandardId` in `types.rs`.

**Done when** `PEP-621` and `BIP-32` are `standard_id` and all tests pass.
Out of scope: space-separated forms such as `PEP 621`, which need tokenizer
changes.

---

## 3. Add a Rust / Python / Go / npm CI failure fixture to `scratee-log`

**Labels:** `good first issue`, `scratee-log`, `tests`

**Context.** The only log fixture,
`crates/scratee-log/tests/fixtures/ci-failure.log`, covers Node/TypeScript,
NDJSON drains, Kubernetes and Java. Other common CI failures have no
regression test, although most of them already extract correctly:

```text
error[E0382]: borrow of moved value: `config`
ModuleNotFoundError: No module named 'requests'
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x4a1b2c]
FAILED tests/test_api.py::test_checkout - AssertionError: 500 != 200
npm ERR! code ERESOLVE
```

**What to do.**

1. Add `crates/scratee-log/tests/fixtures/polyglot-failure.log` with about
   20 to 40 synthetic lines: a `cargo test` failure, a Python traceback, a Go
   panic, a pytest failure and an npm error, mixed with passing-test noise.
   No real hostnames, tokens or paths from your own projects.
2. Add a test in `crates/scratee-log/tests/log_extraction.rs`, modeled on
   `ci_fixture_extracts_expected_signals()`, that checks `E0382`,
   `ModuleNotFoundError`, `SIGSEGV`, `AssertionError` and `ERESOLVE` are
   `error_code` terms on the right `lines`, and calls `assert_spans_valid()`.
3. Check that `--focus-failures` keeps those lines and drops the passing
   tests.

**Done when** the new test passes. If you spot a wrong term, note it in the
pull request: for example, the pytest node ID above currently yields a
`py::test_checkout` `function_symbol`, which deserves its own issue.

---

## 4. Enforce "no `.unwrap()` / `.expect()`" with Clippy

**Labels:** `good first issue`, `tooling`

**Context.** `CONTRIBUTING.md` forbids `.unwrap()` and `.expect()` outside
tests, and the codebase already follows the rule everywhere, including the
tests, which use `match` plus `panic!`. Nothing enforces it, so a pull
request could add one without CI noticing.

**What to do.**

1. In the root `Cargo.toml`, add:

   ```toml
   [workspace.lints.clippy]
   unwrap_used = "deny"
   expect_used = "deny"
   ```

2. Add `[lints]` with `workspace = true` to each of the seven crates in
   `crates/`.
3. Run `cargo clippy --workspace --all-targets -- -D warnings`. It should pass
   with no code changes. If you want tests to be allowed to unwrap in the
   future, add a root `clippy.toml` with `allow-unwrap-in-tests = true` and
   `allow-expect-in-tests = true`.
4. Mention the lint in the rules section of `CONTRIBUTING.md`.

**Done when** clippy passes, and adding a stray `.unwrap()` to
`crates/scratee-core/src/lib.rs` makes it fail.

---

## 5. Docs: render scratee output as a GitHub Actions job summary table

**Labels:** `good first issue`, `docs`

**Context.** The README and the website show
`scratee extract build.log --focus-failures ... -o triage.json` in CI, and
the website appends the raw JSON to `$GITHUB_STEP_SUMMARY`. Raw JSON renders
as one unreadable paragraph in the job summary. A Markdown table of term,
kind and line numbers would be far more useful.

**What to do.**

1. Add `docs/examples/github-actions.md` with a complete workflow job that
   tees test output to `build.log` and, only when the job fails, writes a
   Markdown table to `$GITHUB_STEP_SUMMARY`. A starting point, untested, to
   verify against real output:

   ```bash
   scratee extract build.log --focus-failures --top-k 20 -o triage.json
   {
     echo "### Build failure: top terms"
     echo
     echo "| Term | Kind | Lines |"
     echo "|---|---|---|"
     jq -r '.documents[0].terms[] | "| `\(.term)` | \(.kind) | \(.lines | map(tostring) | join(", ")) |"' triage.json
   } >> "$GITHUB_STEP_SUMMARY"
   ```

2. Install `scratee` in the example with the release installer
   (`curl -fsSL https://scratee.scrapydev20.com/install.sh | sh` and
   `echo "$HOME/.local/bin" >> "$GITHUB_PATH"`).
3. Link the new page from the "30-second demo" section of `README.md`.

**Done when** the example runs on a real failing workflow (a screenshot of
the summary in the pull request is ideal).

---

## Bigger issues to file separately (not good first issues)

- **Letter-spaced PDF text yields no terms.** PDFs that draw text one glyph
  at a time (Chromium and Skia exports, such as Chrome's "Save as PDF") come
  out of `scratee-pdf` as `C V E - 2 0 2 6 - 1 8 4 2 1`.
  `crates/scratee-pdf/SCRATEE Sample Test Fixture.pdf` returns 0 terms from
  2 pages. Fixing it means using glyph positions from `TJ` / `Td` operators
  to decide where real word breaks are.
- **pytest node IDs become function symbols.** `tests/test_api.py::test_checkout`
  yields `py::test_checkout` (`function_symbol`) and `test_api`
  (`identifier`). `scratee-log` could split or drop pytest node IDs during
  normalization.
- **`String::new` and `String::new()` are separate terms** (BENCHMARK.md).
  Merging them changes ranking, so it needs a design note first.
