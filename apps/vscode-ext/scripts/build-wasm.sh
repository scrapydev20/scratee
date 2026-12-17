#!/usr/bin/env sh
# Builds crates/scratee-wasm for Node.js into apps/vscode-ext/wasm/.
#
# wasm-pack resolves --out-dir relative to the crate, so both paths below are
# written from apps/vscode-ext/ (the crate path) and crates/scratee-wasm/ (the
# output path); the script cd's into apps/vscode-ext/ first so it works from
# any working directory.
set -eu

cd "$(dirname "$0")/.."

wasm-pack build ../../crates/scratee-wasm \
  --target nodejs \
  --release \
  --out-dir ../../apps/vscode-ext/wasm

# wasm-pack writes a `*` .gitignore into the output; drop it so the built
# module can be committed and the extension compiles without wasm-pack.
rm -f wasm/.gitignore

echo "scratee-wasm built into $(pwd)/wasm"
