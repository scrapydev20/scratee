#!/usr/bin/env sh
# Builds the scratee-wasm module into apps/web/wasm/ for the static site.
#
# Run from anywhere: the script moves to the repository root first.
# Needs the wasm32 target and wasm-pack:
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-pack --locked
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

if ! command -v wasm-pack >/dev/null 2>&1; then
  echo "error: wasm-pack is not installed (cargo install wasm-pack --locked)" >&2
  exit 1
fi

# --out-dir is relative to the crate directory (crates/scratee-wasm).
wasm-pack build crates/scratee-wasm --target web --profile wasm-release --no-opt --out-dir ../../apps/web/wasm

# wasm-pack writes a catch-all .gitignore; drop it so scratee_wasm.js and
# scratee_wasm_bg.wasm can be committed and served as static files.
rm -f apps/web/wasm/.gitignore

echo "Built apps/web/wasm/:"
ls -l apps/web/wasm
