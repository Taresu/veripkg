#!/usr/bin/env bash
# Build the WebAssembly playground engine (site/veripkg.wasm + site/wasm_exec.js).
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

GOROOT=$(GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go env GOROOT)
WASM_EXEC=""
for candidate in "$GOROOT/lib/wasm/wasm_exec.js" "$GOROOT/misc/wasm/wasm_exec.js"; do
  if [[ -f "$candidate" ]]; then
    WASM_EXEC="$candidate"
    break
  fi
done
if [[ -z "$WASM_EXEC" ]]; then
  echo "error: could not locate wasm_exec.js under GOROOT=$GOROOT" >&2
  exit 1
fi

GOOS=js GOARCH=wasm GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" \
  go build -trimpath -ldflags="-s -w" -o site/veripkg.wasm ./cmd/veripkg-wasm
cp "$WASM_EXEC" site/wasm_exec.js
chmod 0644 site/wasm_exec.js site/veripkg.wasm

raw_size=$(wc -c < site/veripkg.wasm | tr -d ' ')
gz_size=$(gzip -c site/veripkg.wasm | wc -c | tr -d ' ')
printf 'Built site/veripkg.wasm (%s bytes raw, %s bytes gzipped) + site/wasm_exec.js\n' "$raw_size" "$gz_size"
