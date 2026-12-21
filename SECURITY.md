# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories:
open <https://github.com/scrapydev20/scratee/security/advisories/new>, or go
to the repository's **Security** tab and choose **Report a vulnerability**.
Do not open a public issue, pull request or discussion for a security
problem.

Include the affected crate and version (or commit), the input or steps that
trigger the problem, and what you expected to happen. A minimal input file
helps most; make sure it contains no real secrets or customer data.

You can expect an acknowledgement within 7 days. Once a fix is ready, it is
released and the advisory is published with credit to you, unless you
prefer to stay anonymous.

## Supported versions

SCRATEE is pre-1.0. Security fixes go into the latest `0.x` release only.

| Version | Supported |
|---|---|
| 0.2.x | Yes |

## What counts as a vulnerability

In scope, for example:

- A crafted Markdown, log or PDF input that makes any crate panic, hang, or
  use unbounded memory despite the documented limits (such as the PDF
  decompression budget and page limit).
- A span that does not index its input correctly, or reads out of bounds.
- Document text, file paths or extracted terms showing up in logs, error
  messages or anywhere else they should not be.
- `apps/web/install.sh` or `install.ps1` installing a file without verifying
  its checksum, or fetching from anywhere other than this repository's
  GitHub Releases.
- Script injection in the web playground through a crafted input file.

Out of scope: running `scratee-api` on a public network without your own
authentication or rate limiting. It ships with neither by design, and its
README says so.

## The local-only guarantee

SCRATEE is built so your documents and logs never leave your machine:

- `scratee-core`, `scratee-log`, `scratee-pdf`, the `scratee` CLI,
  `scratee-tui`, `scratee-wasm` and `scratee-mcp` make no network calls. There
  is no telemetry, update check or analytics.
- `scratee-mcp` talks only over `stdio` to the agent that started it.
- `scratee-api` only answers the requests it receives. It is stateless and
  never logs request bodies or extracted terms.
- The web playground runs extraction in WebAssembly inside your browser tab.
  The only requests it makes are for its own static files (the page, the
  WASM module and the sample PDF), plus the stylesheet and fonts from Google
  Fonts. Files you drop or paste are never uploaded.
- The install scripts download one archive and `SHA256SUMS.txt` from this
  repository's GitHub Releases and send nothing else.

A change that breaks any of these is treated as a security bug.
