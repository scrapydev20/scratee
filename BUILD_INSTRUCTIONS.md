# SCRATEE v1 Build Instructions

**One rule for this build:** Every prompt you send to an AI model should produce either a compiling `.rs` file, a passing test, or a benchmark number. No new ADRs. No landing page edits.

---

## Tool Assignments

| Tool                                       | Job                                  | When to Use                                                                                        |
| :----------------------------------------- | :----------------------------------- | :------------------------------------------------------------------------------------------------- |
| **Claude Opus 5.5** _(Claude Code)_        | Primary Builder & Test Loop          | Writing `scratee-core`, `scratee-cli`, unit tests, and fixing compiler/clippy errors                       |
| **Gemini 4 Neon** _(Antigravity / Gemini)_ | Adversarial Auditor & Corpus Analyst | Reviewing full `scratee-core` diffs, hunting UTF-8 offset bugs, analyzing false positives on real docs |
| **Grok (X Plus)** _(Cursor + X)_           | Quick Local Tweaks & Distribution    | Fast inline edits in Cursor during manual inspection; formatting and posting `BENCHMARK.md` on X   |

---

## Step 0: Setup (2 minutes)

```bash
# Unzip this folder and enter it
cd scratee

# Ensure Rust 1.100+ is installed
rustup update stable
rustc --version

# Initialize git so every milestone is a clean commit
git init
git add .
git commit -m "chore: initial v1 spec, profile, and workspace manifests"
```

---

## Milestone 1: Build `tokenizer.rs` (Claude Opus 5.5)

Open **Claude Code** inside `scratee/` and run this prompt:

> Read `CLAUDE.md`, `spec.md`, and `skills.md`. Complete **Milestone 1 only**: scaffold `crates/scratee-core/src/` (`lib.rs`, `error.rs`, `types.rs`, `tokenizer.rs`) and write thorough unit tests for the UTF-8 byte-offset tokenizer, including `fixtures/sample-doc.md`. Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test -p scratee-core`. Stop once Milestone 1 is green.

Commit when green:

```bash
git add . && git commit -m "feat(scratee-core): implement byte-offset markdown tokenizer"
```

---

## Milestone 2: Matchers, Profile & Scorer (Claude Opus 5.5)

In **Claude Code**, run:

> Complete **Milestone 2**: implement `profile.rs` (loading `crates/scratee-core/profiles/default-tech.toml` with `include_str!` default), `matchers.rs` (the 5 ordered matchers in `spec.md`), and `scorer.rs` (deterministic scoring, normalization, and sorting). Wire up `Extractor::extract(&self, input: &str) -> ExtractionResult`. Add integration tests on `fixtures/sample-doc.md` verifying every `Span` slices cleanly into the original input. Run fmt, clippy, and `cargo test -p scratee-core`.

Commit when green:

```bash
git add . && git commit -m "feat(scratee-core): add 5 matchers, default profile, and deterministic scorer"
```

---

## Milestone 3: Build `scratee-cli` (Claude Opus 5.5 + Cursor via X Plus)

In **Claude Code**, run:

> Complete **Milestone 3**: implement `crates/scratee-cli/src/main.rs` per `spec.md` (`scratee extract <PATH> [--profile] [--top-k] [--pretty] [--jsonl]`). Ensure directory traversal sorts file paths deterministically. Test against `./fixtures/sample-doc.md` and verify `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.

Inspect the real output yourself:

```bash
cargo run -p scratee -- extract ./fixtures/sample-doc.md --pretty
```

Use **Cursor** (included with X Plus) for any quick formatting or flag tweaks while inspecting the JSON.

Commit when green:

```bash
git add . && git commit -m "feat(scratee-cli): implement markdown folder extraction CLI"
```

---

## Milestone 4: Adversarial Audit (Gemini 4 Neon)

1. Clone one public Markdown docs repo into a temporary folder outside `scratee/` (e.g., `git clone --depth 1 https://github.com/rust-lang/book /tmp/rust-book`).
2. Run your CLI on it:
   ```bash
   cargo run --release -p scratee -- extract /tmp/rust-book/src --top-k 25 > /tmp/rust-book-out.json
   ```
3. Open **Gemini 4 Neon** (set thinking to `high` or `xhigh`), attach `GEMINI.md`, all files in `crates/scratee-core/src/`, `crates/scratee-core/profiles/default-tech.toml`, and a slice of `/tmp/rust-book-out.json`, and run:

> Follow `GEMINI.md`. Audit `scratee-core` for: (1) UTF-8 byte-offset bugs or Markdown edge cases, (2) non-determinism or regex performance issues, and (3) the top 10 false positives in the attached real-docs JSON output. Give concrete, minimal fixes.

4. Apply only the high-impact fixes in Claude Code or Cursor, add regression tests for each bug found, and commit.

---

## Milestone 5: Benchmark & Ship (Claude Opus 5.5 + Grok / X Plus)

1. In **Claude Code**, run:

   > Complete **Milestone 4** from `CLAUDE.md`: add `crates/scratee-core/benches/extract_bench.rs` using Criterion to measure throughput (MB/s) and latency on 2 KB, 20 KB, and 200 KB Markdown inputs, plus a worst-case code-heavy input. Run `cargo bench -p scratee-core`.

2. Measure end-to-end CLI runtime on the public docs repo:

   ```bash
   time cargo run --release -p scratee -- extract /tmp/rust-book/src > /dev/null
   ```

3. Write `BENCHMARK.md` with the raw numbers (hardware, Rust version, docs repo commit hash, total MB, wall time, Criterion MB/s, top 20 extracted terms, and 5 honest failure cases).
4. Push to GitHub (`scrapydev20/scratee`), then use **Grok** to tighten a concise, no-hype launch post sharing the repo and raw benchmark numbers on X.
