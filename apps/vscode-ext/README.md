# SCRATEE for VS Code (local)

A personal, local-first VS Code extension for SCRATEE. It extracts ranked technical terms (CVE IDs, standard IDs, error codes, function symbols, identifiers, acronyms) from Markdown, text and log files. Extraction runs in-process through `crates/scratee-wasm`, compiled for Node.js, so nothing leaves your machine. The extension has no runtime npm dependencies.

## Features

- **SCRATEE sidebar (Terms view).** Opens from the activity bar. It follows the active `.md`, `.mdx`, `.txt` or `.log` editor: extraction runs immediately when you switch tabs and about 300 ms after you stop typing. Each term shows its `kind`, `×count` and `score`. Click a term to jump to its first occurrence, or expand it to see every occurrence.
- **Inline highlights.** Each term gets a thin underline and a faint tint, colored by kind. Hover over a term to see its kind, score and count. To turn highlights on or off, run **SCRATEE: Toggle Highlights**. You can recolor the highlights with the `scratee.*Underline` and `scratee.*Background` theme colors.
- **Routing by file type.** `.log` files go to `extract_log` (with the `logs` profile and `focus_failures: false`). All other files go to `extract` (with the `default-tech` profile).
- **Commands** (open the Command Palette and type `SCRATEE`):
  - **Extract Terms** re-runs extraction on the active editor. It works on any text file, not only the four extensions above.
  - **Triage Active Log (Focus Failures)** runs `extract_log` with `focus_failures: true`. It opens a read-only Markdown summary beside the editor with a failure-term table (line numbers link back into the log), the normalized failure context and the compact JSON.
  - **Copy Compact JSON for AI** copies `{ "terms": [{ term, kind, count, score, lines? }], "metadata_tags": [...] }` to the clipboard, without spans. It then shows an estimate of the tokens this saves compared with pasting the whole file (about 4 characters per token).

### Offsets

`scratee-core` and `scratee-log` return UTF-8 **byte** spans, while VS Code counts UTF-16 code units. `src/utf8.ts` converts all of a document's spans in one linear pass, so highlights and jumps stay exact after characters like `é`, `—`, `→` and `🚀`.

`extract_log` spans index the *normalized* log, which has ANSI codes, timestamps and JSON wrappers removed, and the wasm API has no map from those spans back to the original text. The extension therefore locates each log term on the source `lines` that the engine reports, with a case-insensitive search that only matches whole tokens. If a term cannot be found on a line (for example, inside an escaped JSON string), you can still jump to that line, but the term is not highlighted.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `scratee.topK` | `100` | Maximum number of ranked terms per file |
| `scratee.highlights.enabled` | `true` | Whether inline highlights are shown |
| `scratee.maxFileSizeMB` | `5` | Files larger than this are skipped by automatic extraction |

## Build and install locally

You need Node.js 18 or later, plus Rust and [`wasm-pack`](https://rustwasm.github.io/wasm-pack/) if you rebuild the engine.

```sh
cd apps/vscode-ext

# 1. Build scratee-wasm for Node.js into ./wasm. The output is committed, so you can
#    skip this step unless the Rust crates changed.
sh scripts/build-wasm.sh

# 2. Compile the extension and run the tests.
npm install
npm run compile
npm test

# 3. Package and install.
npm run package                                # writes scratee-0.2.0.vsix
code --install-extension scratee-0.2.0.vsix
```

Reload VS Code after installing. To uninstall, run `code --uninstall-extension scratee-local.scratee`.

During development, open `apps/vscode-ext` in VS Code, run `npm run watch`, and press <kbd>F5</kbd> (**Run Extension**) to start an Extension Development Host.

## Layout

```
apps/vscode-ext/
├── scripts/build-wasm.sh   wasm-pack --target nodejs → ./wasm
├── wasm/                   generated scratee-wasm package (Node.js target)
├── media/scratee.svg       activity bar icon
└── src/
    ├── extension.ts        activation, events, commands
    ├── engine.ts           typed scratee-wasm wrapper, log span location, compact JSON
    ├── utf8.ts             UTF-8 byte offsets → UTF-16 indices
    ├── treeView.ts         Terms view
    ├── highlights.ts       per-kind editor decorations
    ├── triage.ts           read-only triage summary documents
    └── test/               node:test suites (mapper + real wasm)
```
