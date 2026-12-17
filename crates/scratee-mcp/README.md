# scratee-mcp

A local [Model Context Protocol](https://modelcontextprotocol.io) server that
gives AI coding agents (Claude Code, Cursor, Gemini CLI) SCRATEE's
deterministic technical-term extraction over `stdio`.

## Install

```bash
cargo install scratee-mcp        # Rust 1.100+
```

Or use a prebuilt binary: the install scripts put `scratee-mcp` next to
`scratee` (in `~/.local/bin`, or `%LOCALAPPDATA%\scratee\bin` on Windows), and
each [GitHub Release](https://github.com/scrapydev20/scratee/releases) has
archives for Linux, macOS and Windows:

```bash
curl -fsSL https://scratee.scrapydev20.com/install.sh | sh
```

To build from a clone, run `cargo build --release -p scratee-mcp`; the
binary is `target/release/scratee-mcp` (`scratee-mcp.exe` on Windows).

The server reads JSON-RPC from `stdin` and writes only JSON-RPC to `stdout`.
Fatal startup errors go to `stderr`.

## Configure your client

Claude Code (`.mcp.json` in the project root) and Cursor (`.cursor/mcp.json`)
use the same shape. Use the absolute path to the binary (`which scratee-mcp`
prints it):

```json
{
  "mcpServers": {
    "scratee": {
      "command": "/home/you/.local/bin/scratee-mcp",
      "args": []
    }
  }
}
```

For Claude Code, you can also run
`claude mcp add scratee -- "$(which scratee-mcp)"`.

## Tools

| Tool | Arguments | Returns |
| --- | --- | --- |
| `extract_text` | `text` (≤ 2 MiB), `top_k?`, `all_spans?` | `ExtractionResult` JSON |
| `extract_file` | `path`, `top_k?`, `focus_failures?`, `all_spans?` | `ExtractionResult` for `.md`/`.mdx`/`.txt` (≤ 2 MiB, UTF-8); `PdfExtractionResult` for `.pdf` (≤ 10 MiB); `LogExtractionResult` for `.log` (≤ 5 MiB, `logs` profile) |
| `engine_info` | none | `{ engine_version, profile, log_profile, supported_extensions }` |

* `top_k` keeps the top-ranked terms only (for PDFs: per page and in the
  summary).
* Spans are UTF-8 byte offsets into the input text (or into each PDF page's
  normalized text, or the normalized log text). Log terms also list their
  1-indexed `lines` in the file.
* To keep responses small, each term lists only its first 5 `spans` (and,
  for logs, `lines`). `count` stays exact, and a capped term carries
  `"spans_truncated": true` (the field is absent otherwise). Pass
  `"all_spans": true` for every span; the result is then byte-identical to
  the library's `ExtractionResult`, `PdfExtractionResult` or
  `LogExtractionResult`. PDF summary terms list `pages` and are never
  capped.
* `.log` files are CI/CD, build or platform logs: ANSI colors, timestamps,
  syslog and Android logcat framing, UUIDs, URLs and hex IDs are stripped,
  and NDJSON lines are reduced to their message/error/stack payloads.
  `focus_failures: true` keeps only failure lines (logcat `E`/`F` severity
  or a failure marker) and 3 lines of context around each. Terms on failure
  lines and error codes rank above identifiers that only repeat nearby. Invalid UTF-8 in a log is
  replaced rather than rejected.
* Bad input (too large, missing file, unsupported extension, invalid UTF-8,
  corrupt or encrypted PDF) returns a JSON-RPC `-32602` invalid-params error.
  The server keeps running.
* Relative paths resolve against the server's working directory, so prefer
  absolute paths.

## Privacy

The server is stateless and keeps no logs. It never writes document text,
file paths or extracted terms anywhere, and its error messages contain none
of them.
