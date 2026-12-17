# scratee-wasm

WebAssembly bindings for `scratee-core`, `scratee-pdf` and `scratee-log`, so
technical terms can be extracted from Markdown, text, PDF and log files
locally in the browser. Nothing is uploaded.

## Purpose and role

`scratee-wasm` is the browser surface of the workspace. It powers the live
playground in `apps/web/`. The logic lives in plain Rust functions
(`extract_text`, `extract_pdf_document`, `extract_log_text`,
`normalized_log_text`) that are tested natively. The `#[wasm_bindgen]`
exports only convert values to and from JavaScript.

Dependencies: `scratee-core`, `scratee-pdf`, `scratee-log`, `wasm-bindgen`,
`serde-wasm-bindgen`, `serde`. On `wasm32-unknown-unknown`, `lopdf` is
compiled with its `wasm_js` feature. The crate has `publish = false`, and its
`crate-type` is `["cdylib", "rlib"]`.

## Build

Needs the wasm target and [wasm-pack](https://rustwasm.github.io/wasm-pack/):

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked
```

From the repository root:

```bash
wasm-pack build crates/scratee-wasm --target web --release
```

`wasm-pack` writes the module to `crates/scratee-wasm/pkg/` (generated and
git-ignored) and runs `wasm-opt` on it. To rebuild the copy served by the
website, run `sh apps/web/build-wasm.sh` instead. It writes to
`apps/web/wasm/`.

Without `wasm-pack`, run `cargo build --release -p scratee-wasm --target
wasm32-unknown-unknown` followed by `wasm-bindgen --target web --out-dir
crates/scratee-wasm/pkg target/wasm32-unknown-unknown/release/scratee_wasm.wasm`.
This produces the same layout. The `wasm-bindgen` CLI version must match the
crate version in `Cargo.lock`.

### Demo

```bash
cd crates/scratee-wasm && python -m http.server 8000
# open http://localhost:8000/demo/
```

The demo page imports `../pkg/scratee_wasm.js`. It must be served over http:
browsers refuse to load a WebAssembly module from a `file://` page.

## JavaScript API

```js
import init, { extract, extract_pdf, extract_log, normalize_log, version } from './pkg/scratee_wasm.js';
await init();   // fetches scratee_wasm_bg.wasm next to the module

extract(markdownText, 25);                      // ExtractionResult
extract_pdf(new Uint8Array(buffer), 25);        // PdfExtractionResult
extract_log(ciLogText, 25, true);               // LogExtractionResult (logs profile)
normalize_log(ciLogText, true);                 // the text extract_log's spans index
version();                                      // "0.2.0"
```

| Export | Parameters | Returns | Throws |
|---|---|---|---|
| `init(options?)` (default export) | Optional `{ module_or_path }`: a URL, `Response`, bytes or `WebAssembly.Module`. Defaults to `scratee_wasm_bg.wasm` next to the JS file. | `Promise<InitOutput>` | When the module cannot be fetched or compiled |
| `initSync({ module })` | Bytes or a `WebAssembly.Module` | `InitOutput` | When compilation fails |
| `extract(text, topK?)` | `text: string`, `topK?: number` | `ExtractionResult` (profile `default-tech`) | Practically never |
| `extract_pdf(bytes, topK?)` | `bytes: Uint8Array`, `topK?: number` (per page and in the summary) | `PdfExtractionResult` | `invalid PDF: …`, `PDF is password-protected`, `PDF content exceeds the decompression limit of … bytes`, `PDF has more than … pages` |
| `extract_log(text, topK?, focusFailures?)` | `text: string`, `topK?: number`, `focusFailures?: boolean` (default `false`) | `LogExtractionResult` (profile `logs`) | Practically never |
| `normalize_log(text, focusFailures?)` | `text: string`, `focusFailures?: boolean` | `string`: the normalized log text | Never |
| `version()` | none | `string`: the crate version (the workspace and `scratee-core` version) | Never |

- Pass `undefined` for `topK` to keep every term.
- Results are plain JSON-compatible objects, serialized with
  `serde_wasm_bindgen::Serializer::json_compatible()`. They have the same shape
  as the CLI and HTTP API results. See [`scratee-core`](../scratee-core/README.md#key-types-typesrs),
  [`scratee-log`](../scratee-log/README.md#types) and
  [`scratee-pdf`](../scratee-pdf/README.md#result-types).
- Failures throw a JavaScript `Error`. Messages never contain document text.

### Highlighting with byte spans

Spans are **UTF-8 byte** offsets, not JavaScript string (UTF-16) indices.
Slice the encoded bytes:

```js
const bytes = new TextEncoder().encode(text);           // for logs: encode normalize_log(text, focus)
const dec = new TextDecoder();
for (const term of result.terms) {
  for (const { start, end } of term.spans) {
    console.log(term.kind, dec.decode(bytes.subarray(start, end)));
  }
}
```

PDF spans index each page's normalized text, which this module does not
export. Use `summary.terms[].pages` for page citations.

## Design constraints

- **Local only.** No network requests, and documents never leave the tab.
- **Bounded PDF work.** Each call has a 64 MiB budget of decompressed PDF
  content (the library default is 256 MiB), so a hostile file cannot exhaust
  the tab.
- **Synchronous.** Work runs on the calling thread. Use a Web Worker for
  large inputs. The `apps/web` playground caps uploads at 10 MB.
- **Deterministic.** Output is identical to the native crates for the same
  input.
- **Compiled once.** The `default-tech` and `logs` extractors are built on
  first use and cached for the module instance's lifetime.
