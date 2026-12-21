# scratee-pdf

A PDF adapter for `scratee-core`. It extracts technical terms page by page,
using a pure-Rust PDF parser.

## Purpose and role

`scratee-pdf` reads each page's text with [`lopdf`](https://crates.io/crates/lopdf)
(pure Rust, with no C or system libraries), normalizes the text, and runs a
`scratee-core` `Extractor` on every page. It returns per-page results plus a
document-wide summary. All PDF code lives here, so `scratee-core` stays free
of it.

Users: `scratee-cli` (`.pdf` files), `scratee-tui` (`.pdf` files), `scratee-api`
(`POST /v1/extract/pdf`), `scratee-wasm` (`extract_pdf`) and `scratee-mcp`
(`extract_file` on `.pdf`).

Dependencies: `scratee-core`, `lopdf` (default features off), `flate2`,
`serde`, `thiserror`.

## Public API

```rust
use scratee_pdf::{PdfOptions, extract_pdf_bytes, extract_pdf_file, read_pdf_text};

let extractor = scratee_core::Extractor::default_tech()?;
let result = extract_pdf_file(std::path::Path::new("spec.pdf"), &extractor, Some(25))?;

// Page spans index the normalized page text:
let bytes = std::fs::read("spec.pdf")?;
let texts = read_pdf_text(&bytes, &PdfOptions::default())?;   // texts[i] is page i + 1
```

| Function | Signature |
|---|---|
| `extract_pdf_bytes` | `fn extract_pdf_bytes(bytes: &[u8], &Extractor, top_k: Option<usize>) -> Result<PdfExtractionResult>` |
| `extract_pdf_bytes_with_options` | `fn extract_pdf_bytes_with_options(bytes: &[u8], &Extractor, top_k: Option<usize>, &PdfOptions) -> Result<PdfExtractionResult>` |
| `extract_pdf_file` | `fn extract_pdf_file(path: &Path, &Extractor, top_k: Option<usize>) -> Result<PdfExtractionResult>`: not compiled on `wasm32`. |
| `extract_pdf_file_with_options` | The same with explicit `PdfOptions`. Not compiled on `wasm32`. |
| `read_pdf_text` | `fn read_pdf_text(bytes: &[u8], &PdfOptions) -> Result<Vec<String>>`: the exact strings that page spans index. |
| `extract_page_texts` | `fn extract_page_texts(pages: &[String], &Extractor, top_k: Option<usize>) -> Result<PdfExtractionResult>`: the half of extraction that does not touch the PDF. |
| `normalize_text` | `fn normalize_text(text: &str, &NormalizeOptions) -> String` |

`top_k` keeps at most `k` terms on each page **and** in the document summary.

### Options

```rust
pub struct PdfOptions {
    pub normalize: NormalizeOptions,
    pub max_decompressed_bytes: usize,  // default DEFAULT_MAX_DECOMPRESSED_BYTES = 256 MiB
    pub max_pages: usize,               // default DEFAULT_MAX_PAGES = 10_000
}

pub struct NormalizeOptions {           // all true by default; NormalizeOptions::none() disables all
    pub normalize_line_endings: bool,   // \r\n and lone \r -> \n
    pub strip_control_chars: bool,      // drop \0 and other non-printables (keep \n, \t)
    pub rejoin_wrapped_identifiers: bool, // "CVE-2026-\n18421" -> "CVE-2026-18421"
    pub rejoin_small_caps: bool,        // "O NGARO" -> "Ongaro" (LaTeX small caps)
}
```

`rejoin_small_caps` defaults to `true` (also when deserializing options
saved before the field existed).

`scratee-api` and `scratee-wasm` lower the decompression budget to 64 MiB.

### Result types

```rust
pub struct PdfExtractionResult {
    pub engine_version: String,
    pub profile: String,
    pub pages: Vec<PdfPageResult>,      // page order
    pub summary: PdfDocumentSummary,
}

pub struct PdfPageResult {
    pub page_number: u32,               // 1-indexed
    pub input_bytes: usize,             // normalized page text length
    pub terms: Vec<ExtractedTerm>,      // spans index THIS page's normalized text
    pub metadata_tags: Vec<String>,
}

pub struct PdfDocumentSummary {
    pub total_pages: usize,
    pub pages_with_text: usize,
    pub input_bytes: usize,             // sum over pages
    pub is_likely_scanned: bool,        // pages exist but none has text
    pub warnings: Vec<String>,          // e.g. SCANNED_WARNING, "2 of 5 pages have no extractable text"
    pub terms: Vec<PdfDocumentTerm>,    // deduplicated across pages
    pub metadata_tags: Vec<String>,
}

pub struct PdfDocumentTerm {
    pub term: String,                   // most frequent spelling in the document
    pub normalized: String,
    pub kind: TermKind,
    pub score: f64,                     // scored over every occurrence in the document
    pub count: usize,
    pub pages: Vec<u32>,                // ascending, deduplicated (no spans)
}
```

Example (real output for `apps/web/samples/sample-spec.pdf` with
`top_k = Some(2)`, shortened to page 1):

```json
{
  "engine_version": "0.2.0",
  "profile": "default-tech",
  "pages": [
    { "page_number": 1, "input_bytes": 378,
      "terms": [
        { "term": "L2", "normalized": "l2", "kind": "acronym", "score": 0.441383, "count": 2,
          "spans": [{ "start": 21, "end": 23 }, { "start": 230, "end": 232 }] },
        { "term": "CVE-2026-18421", "normalized": "cve-2026-18421", "kind": "cve_id", "score": 0.4,
          "count": 1, "spans": [{ "start": 257, "end": 271 }] }
      ],
      "metadata_tags": ["l2", "cve-2026-18421"] }
  ],
  "summary": {
    "total_pages": 2, "pages_with_text": 2, "input_bytes": 701,
    "is_likely_scanned": false, "warnings": [],
    "terms": [
      { "term": "CVE-2026-18421", "normalized": "cve-2026-18421", "kind": "cve_id",
        "score": 0.530244, "count": 2, "pages": [1, 2] },
      { "term": "EIP-1559", "normalized": "eip-1559", "kind": "standard_id",
        "score": 0.522651, "count": 2, "pages": [1, 2] }
    ],
    "metadata_tags": ["cve-2026-18421", "eip-1559"]
  }
}
```

### Errors

`ScrateePdfError` is `#[non_exhaustive]`:

| Variant | Message | When |
|---|---|---|
| `InvalidPdf(String)` | `invalid PDF: …` | Empty input, not a PDF, or a truncated or corrupted file. |
| `EncryptedPdf` | `PDF is password-protected` | The file needs a password. |
| `ResourceLimit { limit }` | `PDF content exceeds the decompression limit of {limit} bytes` | Decompressed content exceeds the budget (compression bombs, or content shared by many pages). |
| `TooManyPages { limit }` | `PDF has more than {limit} pages` | The page tree exceeds `max_pages`. |
| `Extractor(ScrateeError)` | `extractor error: …` | Matchers failed to compile, which would be a bug. |
| `Io(std::io::Error)` | `cannot read PDF file: …` | `extract_pdf_file*` could not read the file. |

## How text is read

- Strings shown with `Tj`, `TJ`, `'` and `"` are decoded with the current
  font's encoding, including `/ToUnicode` CMaps.
- Line breaks are inferred from positioning. `ET`, `T*`, `'` and `"` end a
  line. `Td`/`TD` with a vertical offset start one, and a horizontal-only
  offset inserts a space. `Tm` starts a line when the vertical position
  changes. A `TJ` gap wider than 150/1000 em becomes a space.
- Pages are tokenized separately, so tokens never run across page
  boundaries.
- **LaTeX small caps.** USENIX, ACM, SOSP and OSDI papers set author names
  and venues in small caps, which text extraction returns as a capital, a
  space and the small capitals: `O NGARO`, `L ISKOV`, `E UROSYS`. Without
  care, `NGARO`, `ISKOV` and `UROSYS` would rank as acronyms. Normalization
  rejoins `<capital> <2+ capitals>` into title case (`Ongaro`, `Liskov`,
  `Eurosys`) before extraction, so spans index the rejoined text. Real
  acronyms after `A` or `I` stay: those merge only for 4+ letter tails
  followed by citation punctuation (`A GRAWAL , M.`) or that look like a
  word (`I NTRODUCTION`), so `A TCP`, `A GPU` and `I O` are untouched.
  Common acronyms (`API`, `CPU`, `TCP`, …) are never merged, so `C API`
  stays as is. Three-letter tails after `A` (`A DYA , A.`) are left alone.
- Text inside Form XObjects and annotations is **not** read. There is no OCR:
  scanned PDFs are flagged with `is_likely_scanned`, not guessed at.

## Guarantees and design constraints

- **Offsets.** Each page span is a UTF-8 byte range into that page's
  normalized text (from `read_pdf_text`), never into the PDF bytes.
  Normalization cuts only at ASCII bytes, so multi-byte characters are never
  split.
- **Deterministic.** The same bytes, extractor and options always give the
  same result.
- **Safe on untrusted input.** Malformed, truncated, encrypted and
  oversized files return a `ScrateePdfError` and never panic. One
  document-wide decompression budget covers content streams, CMaps and
  extracted text.
- **No logging.** Error messages never contain document text or file paths.
- **Local only.** No network or async code. Compiles to `wasm32`.

The `fixtures` feature exposes test-only PDF builders. Enable it only from
`[dev-dependencies]`; it is not part of the stable API.

## Development

```bash
cargo test -p scratee-pdf
cargo run -p scratee-pdf --example inspect_pdf -- apps/web/samples/sample-spec.pdf
```
