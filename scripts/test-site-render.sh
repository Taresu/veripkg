#!/usr/bin/env bash
# Render a version-stamped copy of site/ in headless Chrome and check that its
# JavaScript does not erase the page.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
VERSION="v1.2.3"

chrome="${CHROME_BIN:-}"
if [[ -z "$chrome" ]]; then
  for name in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$name" >/dev/null 2>&1; then
      chrome="$name"
      break
    fi
  done
fi
[[ -n "$chrome" ]] || { echo "error: Chrome not found; set CHROME_BIN" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/repo/scripts"
cp -R "$REPO_ROOT/site" "$tmp/repo/site"
cp "$SCRIPT_DIR/stamp-site.sh" "$tmp/repo/scripts/"
git -C "$tmp/repo" init -q
VERIPKG_VERSION="$VERSION" "$tmp/repo/scripts/stamp-site.sh"

# --no-sandbox: hosted runners may restrict user namespaces, and the only page
# loaded is this repository's own site.
if ! timeout 60 "$chrome" --headless --no-sandbox --disable-gpu \
  --user-data-dir="$tmp/profile" --virtual-time-budget=5000 \
  --dump-dom "file://$tmp/repo/site/index.html" >"$tmp/dom.html" 2>"$tmp/chrome.log"; then
  echo "error: Chrome failed to render the page" >&2
  tail -n 20 "$tmp/chrome.log" >&2
  exit 1
fi

fail() { echo "FAIL: $1" >&2; exit 1; }

grep -q '<h1' "$tmp/dom.html" || fail "the rendered page has no <h1>; its content was erased"
grep -q 'id="install"' "$tmp/dom.html" || fail "the rendered page has no install section"

want=$(grep -o '<span data-veripkg-version' "$REPO_ROOT/site/index.html" | wc -l)
got=$(grep -oE "<span data-veripkg-version(=\"\")?>$VERSION</span>" "$tmp/dom.html" | wc -l)
[[ "$want" -gt 0 && "$got" -eq "$want" ]] || fail "$got of $want version placeholders show $VERSION"

echo "ok: the stamped page renders and all $want version placeholders show $VERSION"
