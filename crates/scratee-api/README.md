# scratee-api

A thin, stateless HTTP wrapper around `scratee-core`, `scratee-pdf` and
`scratee-log`, built on Axum.

## Purpose and role

`scratee-api` exposes the same extraction engine as the CLI to pipelines
and services that would rather send an HTTP request than run a binary. It
is the only crate in the workspace allowed to depend on `axum`, `tokio`
and `tower-http` (ADR-005). It holds no state beyond two compiled
extractors and never persists or logs request data.

Dependencies: `scratee-core`, `scratee-pdf`, `scratee-log`, `axum`, `tokio`,
`tower-http` (`limit`, `cors`), `serde`.

## Run

```bash
cargo run --release -p scratee-api           # listens on 0.0.0.0:3000
PORT=8080 cargo run --release -p scratee-api # listens on 0.0.0.0:8080
```

Or with Docker (the `Dockerfile` is at the repository root and builds a
distroless, non-root image):

```bash
docker build -t scratee-api .
docker run --rm -p 3000:3000 scratee-api
```

| Setting | Behavior |
|---|---|
| `PORT` | Port to bind on `0.0.0.0`. Unset or empty means `3000`. An invalid value exits with code 1. |
| Shutdown | Graceful on Ctrl+C, or on SIGTERM on Unix (`docker stop`). |
| stderr | `scratee-api <version> listening on <addr>` at startup and `scratee-api stopped` at shutdown. Nothing else, and never request data. |

## Routes

| Method | Path | Request | Response | Body limit |
|---|---|---|---|---|
| `GET` | `/health` | — | `Health` | — |
| `POST` | `/v1/extract` | JSON `ExtractRequest` | `ExtractionResult` | 2 MiB |
| `POST` | `/v1/extract/log` | JSON `ExtractLogRequest` | `LogExtractionResult` | 5 MiB |
| `POST` | `/v1/extract/pdf[?top_k=N]` | raw PDF bytes | `PdfExtractionResult` | 10 MiB |

The Markdown and PDF routes use the `default-tech` profile. The log route
uses `logs`.

### `GET /health`

```bash
curl -s http://127.0.0.1:3000/health
```

```json
{ "status": "ok", "version": "0.2.0" }
```

`version` is the `scratee-api` crate version.

### `POST /v1/extract`: Markdown or plain text

Request body (`Content-Type: application/json`; unknown fields are rejected):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `text` | string | yes | Markdown or plain text |
| `top_k` | integer ≥ 0 | no | Keep at most this many terms. `metadata_tags` is rebuilt to match. |

```bash
curl -s -X POST http://127.0.0.1:3000/v1/extract \
  -H 'content-type: application/json' \
  -d '{"text": "On `ECONNREFUSED`, call `retryWithBackoff()`. See RFC-9110.", "top_k": 25}'
```

Response: an `ExtractionResult`:

```json
{
  "engine_version": "0.2.0",
  "profile": "default-tech",
  "input_bytes": 59,
  "terms": [
    { "term": "ECONNREFUSED", "normalized": "econnrefused", "kind": "error_code",
      "score": 0.44186, "count": 1, "spans": [{ "start": 4, "end": 16 }] },
    { "term": "retryWithBackoff()", "normalized": "retrywithbackoff()", "kind": "function_symbol",
      "score": 0.428571, "count": 1, "spans": [{ "start": 25, "end": 43 }] },
    { "term": "RFC-9110", "normalized": "rfc-9110", "kind": "standard_id",
      "score": 0.392713, "count": 1, "spans": [{ "start": 50, "end": 58 }] }
  ],
  "metadata_tags": ["econnrefused", "retrywithbackoff()", "rfc-9110"]
}
```

`spans` are UTF-8 byte offsets into `text`.

### `POST /v1/extract/log`: CI/CD, build and platform logs

Request body (`Content-Type: application/json`; unknown fields are rejected):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `text` | string | yes | Raw log text: console output (ANSI colors are fine) or NDJSON |
| `top_k` | integer ≥ 0 | no | Keep at most this many terms |
| `focus_failures` | boolean | no (default `false`) | Keep only failure lines plus 3 lines of context on each side |

```bash
# jq -Rs reads the whole file as one JSON string
curl -s -X POST http://127.0.0.1:3000/v1/extract/log \
  -H 'content-type: application/json' \
  -d "$(jq -Rs '{text: ., top_k: 20, focus_failures: true}' build.log)"
```

Response: a `LogExtractionResult` (shortened to one term):

```json
{
  "engine_version": "0.2.0",
  "profile": "logs",
  "total_lines": 20,
  "processed_lines": 17,
  "json_lines_detected": 2,
  "ansi_stripped": true,
  "input_bytes": 1936,
  "normalized_bytes": 1024,
  "terms": [
    { "term": "CrashLoopBackOff", "normalized": "crashloopbackoff", "kind": "error_code",
      "score": 0.666667, "count": 1, "spans": [{ "start": 721, "end": 737 }], "lines": [16] }
  ],
  "metadata_tags": ["crashloopbackoff"]
}
```

`spans` index the **normalized** log text, which you can reproduce with
`scratee_log::normalize_log_with` or `scratee-wasm`'s `normalize_log`.
`lines` are 1-indexed lines of the input.
Unlike the CLI and MCP server, the API returns every span (no
`spans_truncated` cap).

### `POST /v1/extract/pdf`: PDF documents

- The body is the raw PDF bytes.
- `Content-Type` must be `application/pdf` or `application/octet-stream`.
  Parameters are ignored and case does not matter.
- Optional query `top_k` keeps at most N terms per page and in the summary.
  No other query keys are accepted.
- Decompressed content is capped at 64 MiB per request
  (`MAX_PDF_DECOMPRESSED_BYTES`).

```bash
curl -s -X POST 'http://127.0.0.1:3000/v1/extract/pdf?top_k=25' \
  -H 'content-type: application/pdf' \
  --data-binary @whitepaper.pdf
```

Response: a `PdfExtractionResult` with `engine_version`, `profile`,
`pages[]` (`page_number`, `input_bytes`, `terms` with spans into that page's
normalized text, `metadata_tags`) and `summary` (`total_pages`,
`pages_with_text`, `input_bytes`, `is_likely_scanned`, `warnings`, `terms`
with `pages` instead of spans, `metadata_tags`). See
[`scratee-pdf`](../scratee-pdf/README.md#result-types) for the full schema.

## Errors

Every error from the extract routes is JSON:

```json
{ "error": "human-readable message" }
```

| Status | When |
|---|---|
| `400 Bad Request` | Malformed JSON. An invalid, empty, truncated or corrupted PDF (`invalid PDF: …`). A bad PDF query string, such as a non-integer `top_k` or an unknown key. |
| `413 Payload Too Large` | The body exceeds the route's limit (2 / 5 / 10 MiB). |
| `415 Unsupported Media Type` | A JSON route without `Content-Type: application/json`, or the PDF route without `application/pdf` or `application/octet-stream`. |
| `422 Unprocessable Entity` | Well-formed JSON of the wrong shape (missing `text`, wrong types, unknown fields). A password-protected PDF, a PDF that exceeds the decompression budget, or one with too many pages. |
| `500 Internal Server Error` | `{"error":"extraction failed"}`. This should not happen. |
| `404` / `405` | An unknown route, or the wrong method (Axum defaults). |

Error messages never contain document text or extracted terms.

## CORS

All routes allow any origin, `GET` and `POST`, and the `Content-Type`
request header.

## Library use

The router is exported for embedding and for tests:

```rust
let state = scratee_api::AppState::new()?;      // compiles default-tech + logs once
let router: axum::Router = scratee_api::app(state);
```

Public items: `app`, `AppState { default_tech, logs }`, `ExtractRequest`,
`ExtractLogRequest`, `PdfQuery`, `Health`, `pdf_options()`, and the constants
`MAX_BODY_BYTES`, `MAX_LOG_BODY_BYTES`, `MAX_PDF_BODY_BYTES`,
`MAX_PDF_DECOMPRESSED_BYTES`, `PDF_CONTENT_TYPES` and `VERSION`.

## Design constraints

- **Stateless.** Both extractors are built once at startup and shared
  read-only as `Arc<Extractor>` through Axum `State`. Nothing is stored
  between requests.
- **Non-blocking.** Extraction and PDF parsing are CPU-bound and run in
  `tokio::task::spawn_blocking`, so they never stall the async workers.
- **Deterministic.** The same request always gets the same response body.
- **No request logging.** Request bodies, document text and extracted terms
  are never logged.
- **Out of scope** without a new ADR: auth, rate limiting, persistence and
  request logging. Put a gateway in front if you need them.
- The server makes no outbound network calls.

## Development

```bash
cargo test -p scratee-api      # integration tests via tower::ServiceExt::oneshot
```
