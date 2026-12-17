# scratee-cli

The `scratee` binary extracts exact technical identifiers from Markdown, PDF
and log files, with UTF-8 byte offsets, and prints deterministic JSON.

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
`walkdir`, `serde_json`, `anyhow`.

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
      --focus-failures       For .log files, extract only failure lines (error, fatal, panic, exception, failed,
                             killed, timeout, ...) and the 3 lines on either side
      --pretty               Pretty-print the JSON output                           [conflicts with --jsonl]
      --jsonl                Emit one JSON object per document, one per line
  -h, --help                 Print help

scratee --version            Print version (e.g. "scratee 0.1.0")
```

`extract` is the only subcommand.

### Options in detail

| Flag | Behavior |
|---|---|
| `--profile <NAME\|FILE>` | `default-tech` or `logs` selects a built-in profile. Any other value is read as a TOML profile file (schema in [`scratee-core`](../scratee-core/README.md#profiles)). The profile then applies to **every** file, `.log` files included. |
| `--top-k <N>` / `--top <N>` | Truncates each document's `terms` (and each PDF page's `terms`, and the PDF summary) to `N`. `metadata_tags` is rebuilt to match. |
| `--focus-failures` | Applies to `.log` files only and does nothing for other formats. It keeps lines that contain a failure marker plus 3 lines of context on each side. |
| `--pretty` | Indents the single JSON report. It cannot be combined with `--jsonl`. |
| `--jsonl` | Prints one self-contained JSON object per document instead of one report. |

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
# Triage a failing CI log (logs profile, failure windows only)
scratee extract build.log --focus-failures --top 20 --pretty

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
```

## Output

### Default: one report per run

```json
{
  "engine_version": "0.1.0",
  "profile": "default-tech",
  "files_processed": 1,
  "documents": [ { "path": "…", "…": "format-specific fields, below" } ]
}
```

`profile` is the profile used for Markdown and PDF files. A `.log` document
extracted with a different profile carries its own `"profile": "logs"`.

### `--jsonl`: one object per document

```json
{"engine_version":"0.1.0","profile":"default-tech","path":"fixtures/sample-doc.md","input_bytes":1148,"terms":[{"term":"RAG","normalized":"rag","kind":"acronym","score":0.516133,"count":2,"spans":[{"start":9,"end":12},{"start":95,"end":98}]}],"metadata_tags":["rag"]}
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
{ "path": "build.log", "profile": "logs", "format": "log",
  "total_lines": 20, "processed_lines": 17, "json_lines_detected": 2, "ansi_stripped": true,
  "input_bytes": 1936, "normalized_bytes": 1080,
  "terms": [{ "term": "CrashLoopBackOff", "normalized": "crashloopbackoff", "kind": "error_code",
              "score": 0.4, "count": 1, "spans": [{ "start": 777, "end": 793 }], "lines": [16] }],
  "metadata_tags": ["crashloopbackoff"] }
```

`kind` is one of `cve_id`, `standard_id`, `error_code`, `function_symbol`,
`identifier` or `acronym`. `score` is in `[0, 1]`. Terms are sorted by score
descending, then term, then kind.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. Also returned when the downstream pipe closes early (`scratee … \| head`). |
| `1` | Runtime error. A message prefixed `error:` goes to stderr, for example a path that does not exist, a file that is not UTF-8, an invalid or encrypted PDF, or an unreadable or invalid profile. Nothing is written to stdout. |
| `2` | Usage error from argument parsing: an unknown flag, a missing `<PATH>`, or `--pretty` combined with `--jsonl`. |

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
  JSON, and stderr carries only the final error message.
