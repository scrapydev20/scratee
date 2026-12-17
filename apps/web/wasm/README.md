# scratee-wasm

WebAssembly bindings for `scratee-core`, `scratee-pdf` and `scratee-log`: extract technical
terms from Markdown, text, PDF and log files locally in the browser. Nothing is
uploaded.

## Build the demo

Needs the wasm target and [wasm-pack](https://rustwasm.github.io/wasm-pack/):

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked
```

From the repository root:

```bash
wasm-pack build crates/scratee-wasm --target web --release

cd crates/scratee-wasm && python -m http.server 8000
# open http://localhost:8000/demo/
```

`wasm-pack` writes the module to `crates/scratee-wasm/pkg/` (generated and
git-ignored) and runs `wasm-opt` on it. The demo page imports
`../pkg/scratee_wasm.js`. It must be served over http: browsers refuse to load a
WebAssembly module from a `file://` page.

Without `wasm-pack`, `cargo build --release -p scratee-wasm --target
wasm32-unknown-unknown` followed by `wasm-bindgen --target web --out-dir
crates/scratee-wasm/pkg target/wasm32-unknown-unknown/release/scratee_wasm.wasm`
produces the same layout (the `wasm-bindgen` CLI version must match the
crate in `Cargo.lock`).

## JavaScript API

```js
import init, { extract, extract_pdf, extract_log, normalize_log, version } from './pkg/scratee_wasm.js';  // path relative to your page
await init();

extract(markdownText, 25);                      // ExtractionResult
extract_pdf(new Uint8Array(buffer), 25);        // PdfExtractionResult
extract_log(ciLogText, 25, true);               // LogExtractionResult (logs profile)
normalize_log(ciLogText, true);                 // the text extract_log's spans index
```

The second argument is an optional `top_k` (`undefined` keeps every term).
For logs, the third is an optional `focusFailures` (keep only failure lines and
3 lines of context around each).
Results are plain JSON-compatible objects with the same shape as the CLI and
HTTP API. Failures throw an `Error` such as `invalid PDF: missing %PDF- header`
or `PDF is password-protected`; messages never contain document text.

PDF extraction uses a 64 MiB budget of decompressed content per call (the
library default is 256 MiB), so a hostile file cannot exhaust the tab. Work
runs on the calling thread: the demo limits uploads to 10 MB.
