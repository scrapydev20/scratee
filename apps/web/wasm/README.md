# scratee-wasm

WebAssembly bindings for `scratee-core`, `scratee-pdf` and `scratee-log`, so
technical term extraction, configurable noise filtering (`FilterConfig`), and
deterministic remediation lookup run locally in the browser. Nothing is
uploaded.

Live guide and interactive browser labs:
https://scratee.scrapydev20.com/wasm.html

## Purpose and role

`scratee-wasm` is the browser surface of the workspace. It powers the live
workbench and WASM labs in `apps/web/` and the VS Code extension in
`apps/vscode-ext/`. The logic lives in plain Rust functions (`extract_text`,
`extract_text_with_options`, `extract_pdf_document`, `extract_log_text`,
`extract_log_text_with_options`, `normalized_log_text`,
`lookup_term_remediation`) that are tested natively. The `#[wasm_bindgen]`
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
website, run `sh apps/web/build-wasm.sh` (or on Windows PowerShell:
`wasm-pack build crates/scratee-wasm --target web --release --out-dir ../../apps/web/wasm`).
It writes directly to `apps/web/wasm/`.

Without `wasm-pack`, run `cargo build --release -p scratee-wasm --target
wasm32-unknown-unknown` followed by `wasm-bindgen --target web --out-dir
crates/scratee-wasm/pkg target/wasm32-unknown-unknown/release/scratee_wasm.wasm`.
This produces the same layout. The `wasm-bindgen` CLI version must match the
crate version in `Cargo.lock`.

### Local preview

Browsers refuse to load WebAssembly over `file://`, so serve over HTTP:

```bash
# Full website + workbench + interactive WASM labs
python -m http.server 8080 -d apps/web
# open http://localhost:8080/ or http://localhost:8080/wasm.html

# Minimal crate demo
python -m http.server 8000 -d crates/scratee-wasm
# open http://localhost:8000/demo/
```

## JavaScript API

```js
import init, {
  extract,
  extract_with_options,
  extract_pdf,
  extract_log,
  extract_log_with_options,
  normalize_log,
  lookup_remediation,
  default_filter_config,
  term_kinds,
  version,
} from './pkg/scratee_wasm.js';

await init(); // fetches scratee_wasm_bg.wasm next to the module

const cfg = default_filter_config();
extract(markdownText, 25);                                    // ExtractionResult
extract_with_options(markdownText, 25, cfg, true);            // ExtractionResult + remediations
extract_pdf(new Uint8Array(buffer), 25);                      // PdfExtractionResult
extract_log(ciLogText, 25, true);                             // LogExtractionResult (logs profile)
extract_log_with_options(ciLogText, 25, true, cfg, true);     // LogExtractionResult + remediations
normalize_log(ciLogText, true);                               // text that extract_log's spans index
lookup_remediation('OOMKilled', 'infra_state');               // { cause, fix, verify_cmd } | null
term_kinds();                                                 // 11 TermKind names in precedence order
version();                                                    // "0.2.1"
```

| Export | Parameters | Returns | Throws |
|---|---|---|---|
| `init(options?)` (default export) | Optional `{ module_or_path }`: a URL, `Response`, bytes or `WebAssembly.Module`. Defaults to `scratee_wasm_bg.wasm` next to the JS file. | `Promise<InitOutput>` | When the module cannot be fetched or compiled |
| `initSync({ module })` | Bytes or a `WebAssembly.Module` | `InitOutput` | When compilation fails |
| `extract(text, topK?)` | `text: string`, `topK?: number` | `ExtractionResult` (profile `default-tech`) | Practically never |
| `extract_with_options(text, topK?, filterConfig?, includeFixes?)` | `text: string`, `topK?: number`, `filterConfig?: FilterConfig`, `includeFixes?: boolean` (default `false`) | `ExtractionResult` plus optional `remediations` map | When `filterConfig` is malformed |
| `extract_pdf(bytes, topK?)` | `bytes: Uint8Array`, `topK?: number` (per page and in the summary) | `PdfExtractionResult` | `invalid PDF: …`, `PDF is password-protected`, decompression or page limit errors |
| `extract_log(text, topK?, focusFailures?)` | `text: string`, `topK?: number`, `focusFailures?: boolean` (default `false`) | `LogExtractionResult` (profile `logs`) | Practically never |
| `extract_log_with_options(text, topK?, focusFailures?, filterConfig?, includeFixes?)` | `text: string`, `topK?: number`, `focusFailures?: boolean`, `filterConfig?: FilterConfig`, `includeFixes?: boolean` (default `true`) | `LogExtractionResult` plus optional `remediations` map | When `filterConfig` is malformed |
| `normalize_log(text, focusFailures?)` | `text: string`, `focusFailures?: boolean` | `string`: the normalized log text | Never |
| `lookup_remediation(term, kind)` | `term: string`, `kind: TermKind` | `RemediationHint \| null` (`{ cause, fix, verify_cmd? }`) | When `kind` is not a recognized `TermKind` |
| `default_filter_config()` | none | Default `FilterConfig` object | Never |
| `term_kinds()` | none | All 11 `TermKind` strings in matcher precedence order | Never |
| `version()` | none | `string`: the workspace and `scratee-core` version | Never |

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
const bytes = new TextEncoder().encode(text); // for logs: encode normalize_log(text, focus)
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
  large inputs. The `apps/web` workbench caps uploads at 10 MB.
- **Deterministic.** Output is identical to the native crates for the same
  input.
- **Compiled once.** The `default-tech` and `logs` extractors are built on
  first use and cached for the module instance's lifetime.
