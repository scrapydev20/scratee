# scratee-cli

The `scratee` binary extracts exact technical identifiers from Markdown, PDF
and log files, with UTF-8 byte offsets, and prints deterministic JSON (or,
on a terminal, a compact table).

## Purpose and role

`scratee-cli` is the local and CI surface of the workspace. It picks an
adapter for each file and wraps the result in a JSON report:

| File (extension, case-insensitive) | Processed by | Default profile |
|---|---|---|
| `.md`, `.mdx`, or any other file given directly | `scratee-core` (read as UTF-8) | `default-tech` |
| `.pdf` | `scratee-pdf` | `default-tech` |
| `.log` | `scratee-log` | `logs` |

A directory walk picks up only `.md`, `.mdx`, `.pdf` and `.log` files. A
file passed directly with any other extension (for example `.txt`) is read
as UTF-8 Markdown.

Dependencies: `scratee-core`, `scratee-pdf`, `scratee-log`, `clap`,
`walkdir`, `serde_json`, `anyhow`, `anstyle` and `anstream` (table colors).

## Install

The crate is published as `scratee` (its source lives in `crates/scratee-cli`):

```bash
cargo install scratee            # Rust 1.100+; builds the `scratee` binary
```

Prebuilt `scratee` and `scratee-mcp` binaries for Linux (x86_64), macOS
(Apple Silicon and Intel) and Windows (x86_64) are attached to each
[GitHub Release](https://github.com/scrapydev20/scratee/releases), with a
`SHA256SUMS.txt`. The install scripts download the right archive, verify its
checksum and install both binaries:

```bash
# macOS / Linux: installs into ~/.local/bin (override with SCRATEE_INSTALL_DIR)
curl -fsSL https://scratee.scrapydev20.com/install.sh | sh
```

```powershell
# Windows (PowerShell): installs into %LOCALAPPDATA%\scratee\bin
irm https://scratee.scrapydev20.com/install.ps1 | iex
```

To build from a clone instead, run `cargo build --release -p scratee`. The
binary is `target/release/scratee`.

## Usage

```text
scratee extract [OPTIONS] <PATH>

Arguments:
  <PATH>  Markdown, PDF or log file, or directory to walk recursively for .md/.mdx/.pdf/.log files

Options:
      --profile <NAME|FILE>  Built-in profile (`default-tech` or `logs`) or a custom TOML file, used for every file.
                             Default: `default-tech`, and `logs` for .log files
      --top-k <N>            Keep at most N terms per document (and per PDF page)   [alias: --top]
      --focus-failures       For .log files, extract only failure lines (error/fatal severity, error, fatal, panic,
                             exception, failed, crashed, timeout, ...) and the 3 lines on either side
      --format <FORMAT>      Output format: `auto` prints a table on a terminal and compact JSON when piped
                             [default: auto] [possible values: auto, table, json]
      --json                 Shorthand for `--format json`
      --pretty               Pretty-print the JSON output (implies JSON)            [conflicts with --jsonl]
      --jsonl                Emit one JSON object per document, one per line (implies JSON)
      --color <WHEN>         When to color the table [default: auto] [possible values: auto, always, never]
      --all-spans            Keep every entry of each term's `spans` and `lines` arrays in JSON output
      --max-spans <N>        Keep at most N entries of each term's `spans` and `lines` arrays in JSON output
                             [default: 5]
  -o, --output <FILE>        Write indented JSON (JSONL with --jsonl) to FILE as UTF-8 instead of printing
  -h, --help                 Print help

scratee --version            Print version (e.g. "scratee 0.2.0")
```

`extract` is the only subcommand.

### Options in detail

| Flag | Behavior |
|---|---|
| `--profile <NAME\|FILE>` | `default-tech` or `logs` selects a built-in profile. Any other value is read as a TOML profile file (schema in [`scratee-core`](../scratee-core/README.md#profiles)). The profile then applies to **every** file, `.log` files included. |
| `--top-k <N>` / `--top <N>` | Truncates each document's `terms` (and each PDF page's `terms`, and the PDF summary) to `N`. `metadata_tags` is rebuilt to match. |
| `--focus-failures` | Applies to `.log` files only and does nothing for other formats. It keeps failure lines (a logcat `E`/`F` severity or a failure marker such as `error`, `fatal`, `exception`, `crashed`, `exited abnormally`, `timeout`) plus 3 lines of context on each side. See [`scratee-log`](../scratee-log/README.md#failure-lines-and-ranking). |
| `--format <auto\|table\|json>` | `auto` (the default) prints a table when stdout is a terminal and compact JSON when it is piped or redirected, so scripts are unaffected. `table` forces the table, `json` forces JSON. |
| `--json` | Shorthand for `--format json`. |
| `--pretty` | Indents the single JSON report (implies JSON). It cannot be combined with `--jsonl` or `--format table`. |
| `--jsonl` | Prints one self-contained JSON object per document instead of one report (implies JSON). |
| `--color <auto\|always\|never>` | Colors in the table. `auto` colors only on a terminal, never when `NO_COLOR` is set, and always when `CLICOLOR_FORCE` is set. JSON output is never colored. |
| `--max-spans <N>` / `--all-spans` | JSON lists at most 5 `spans` (and, for logs, `lines`) per term by default. `count` stays exact, and a capped term carries `"spans_truncated": true`. `--max-spans` changes the cap and `--all-spans` removes it. |
| `-o, --output <FILE>` | Writes indented JSON (or JSONL with `--jsonl`) to `FILE` as UTF-8 and prints one line to stderr, such as `Wrote 12 terms to result.json (3.4 KB)`. No `--format json` needed. Prefer it to `>` in Windows PowerShell 5.1, whose redirection writes UTF-16. |

### Input: files and directories (no stdin)

`<PATH>` must be a regular file or a directory. Directories are walked
recursively, and files are processed in lexicographic order of their
relative path, with `/` separators on every platform, so output is
byte-identical across runs and operating systems. Reported paths use `/`
separators with any leading `./` removed.

The CLI does **not** read standard input. To process piped output, save it
to a file first:

```bash
npm test 2>&1 | tee build.log
scratee extract build.log --focus-failures --top 20
```

## Examples

```bash
# Triage a failing CI log in the terminal (a table of the top terms)
scratee extract build.log --focus-failures

# Save the full result as UTF-8 JSON (safe in Windows PowerShell too)
scratee extract build.log --focus-failures --top 20 -o triage.json

# One Markdown file
scratee extract README.md --top-k 10

# A PDF: per-page terms plus a document summary
scratee extract docs/whitepaper.pdf --top 25 --pretty

# A whole docs tree, one JSON object per document
scratee extract ./docs --jsonl > terms.jsonl

# Force one profile for every file, or use a custom TOML profile
scratee extract ./ci-logs --profile logs
scratee extract ./docs --profile ./my-profile.toml

# Pipe into jq: the top terms of each document
scratee extract ./docs --jsonl --top 3 | jq -c '{path, tags: .metadata_tags}'

# Every span of every term, not just the first 5
scratee extract README.md --json --all-spans
```

## Terminal output

On a terminal, `scratee extract` prints a compact table instead of JSON:
a summary line, then the top terms (20 unless `--top-k` says otherwise).
There are no borders, progress bars or full-screen UI, and the `kind`
column is the only colored one.

```text
$ scratee extract Android_2k.log --focus-failures --top-k 5
scratee 0.2.0 · Android_2k.log · logs · 89 of 2000 lines · 5 terms

#  term                     kind        score  count
1  AndroidRuntimeException  error_code  0.808      3
2  ClassCastException       error_code  0.667      1
3  SYSTEM_INFO              identifier  0.662      6
4  quick_settings           identifier  0.662      6
5  UI                       acronym     0.606      6

pass --json to pipe or -o result.json to export
```

Piped or redirected (`scratee extract x.md | jq`, `> out.json`), the
output is the same compact JSON as before.

## Output

### Default: one report per run

```json
{
  "engine_version": "0.2.0",
  "profile": "default-tech",
  "files_processed": 1,
  "documents": [ { "path": "…", "…": "format-specific fields, below" } ]
}
```

`profile` is the profile every document was extracted with: `logs` for a
single `.log` file, `default-tech` for Markdown and PDFs, or the
`--profile` value. When one run mixes profiles (a folder with `.log` and
`.md` files and no `--profile`), it is `"mixed"` and every document carries
its own `profile`. A document only carries `profile` when it differs from
the top-level value.

### `--jsonl`: one object per document

```json
{"engine_version":"0.2.0","profile":"default-tech","path":"fixtures/sample-doc.md","input_bytes":1148,"terms":[{"term":"RAG","normalized":"rag","kind":"acronym","score":0.516133,"count":2,"spans":[{"start":9,"end":12},{"start":95,"end":98}]}],"metadata_tags":["rag"]}
```

Here `profile` is always the profile that document was extracted with.

### Document shapes

The examples below are real output, shortened to one term each.

**Markdown / text**: `path`, `input_bytes`, `terms[]`, `metadata_tags[]`.
Spans index the file's exact text.

```json
{ "path": "qs.md", "input_bytes": 95,
  "terms": [{ "term": "ECONNREFUSED", "normalized": "econnrefused", "kind": "error_code",
              "score": 0.44186, "count": 1, "spans": [{ "start": 20, "end": 32 }] }],
  "metadata_tags": ["econnrefused"] }
```

**PDF**: `"format": "pdf"`, the document summary fields (`total_pages`,
`pages_with_text`, `input_bytes`, `is_likely_scanned`, `warnings`, `terms[]`
with `pages` instead of `spans`, `metadata_tags`) and `pages[]` (each with
`page_number`, `input_bytes`, `terms[]` with spans into that page's
normalized text, and `metadata_tags`).

**Log**: `"format": "log"`, `profile` (when it differs from the report's),
`total_lines`, `processed_lines`, `json_lines_detected`, `ansi_stripped`,
`input_bytes`, `normalized_bytes`, `terms[]` (each with `spans` into the
normalized log text and 1-indexed input `lines`), and `metadata_tags`.

```json
{ "path": "build.log", "format": "log",
  "total_lines": 20, "processed_lines": 17, "json_lines_detected": 2, "ansi_stripped": true,
  "input_bytes": 1936, "normalized_bytes": 1024,
  "terms": [{ "term": "CrashLoopBackOff", "normalized": "crashloopbackoff", "kind": "error_code",
              "score": 0.666667, "count": 1, "spans": [{ "start": 721, "end": 737 }], "lines": [16] }],
  "metadata_tags": ["crashloopbackoff"] }
```

`kind` is one of `cve_id`, `standard_id`, `error_code`, `function_symbol`,
`identifier` or `acronym`. `score` is in `[0, 1]`. Terms are sorted by score
descending, then term, then kind.

A term with more than 5 occurrences lists only its first 5 `spans` (and
`lines`), keeps its exact `count`, and adds `"spans_truncated": true`:

```json
{ "term": "RAG", "normalized": "rag", "kind": "acronym", "score": 0.589672, "count": 8,
  "spans": [{ "start": 0, "end": 3 }, { "start": 15, "end": 18 }, { "start": 19, "end": 22 },
            { "start": 23, "end": 26 }, { "start": 27, "end": 30 }],
  "spans_truncated": true }
```

Pass `--all-spans` for every span.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. Also returned when the downstream pipe closes early (`scratee … \| head`). |
| `1` | Runtime error. A message prefixed `error:` goes to stderr, for example a path that does not exist, a file that is not UTF-8, an invalid or encrypted PDF, or an unreadable or invalid profile. Nothing is written to stdout. |
| `2` | Usage error from argument parsing: an unknown flag, a missing `<PATH>`, `--pretty` combined with `--jsonl`, or `--all-spans` combined with `--max-spans`. (`--format table` with `--pretty` or `--jsonl` exits with `1`.) |

With the default and `--pretty` output, every file is extracted before
anything is printed, so a failure produces no partial report. With
`--jsonl`, documents already processed have been printed when a later
file fails.

## Design constraints

- **Deterministic.** Sorted directory walks plus a deterministic core give
  byte-identical output for identical inputs.
- **Local only.** The CLI makes no network calls, sends no telemetry and
  needs no API keys, so it runs offline on CI runners.
- **Synchronous.** No async runtime and no logging. stdout carries only
  JSON or the table, and stderr carries only the final error message (or
  the `-o` confirmation line).
- **Small.** The table is plain Rust column math plus `anstyle`/`anstream`
  (already in the tree through `clap`); no TUI, clipboard or table crates.
