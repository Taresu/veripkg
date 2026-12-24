#!/usr/bin/env bash
# Stamp the release version into site/index.html for the deployed copy.
#
# The source keeps a placeholder so the repository never carries a stale tag.
# `wrangler deploy` runs this before uploading, so the Live Verifier's install
# snippet always points at the version being deployed. Outside a release (no
# git tag, or a dirty tree) it falls back to the placeholder, which the page
# renders as "latest" / "vX.Y.Z" instead of a wrong tag.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

INDEX="site/index.html"
[[ -f "$INDEX" ]] || { echo "error: $INDEX not found" >&2; exit 1; }

version="${VERIPKG_VERSION:-}"
if [[ -z "$version" ]]; then
  # Exact tag on HEAD, if any. `--dirty` keeps an uncommitted tree from
  # advertising a tag it does not match.
  version=$(git describe --tags --exact-match --dirty 2>/dev/null || true)
fi

if [[ -z "$version" || "$version" == *-dirty ]]; then
  printf 'No release tag on HEAD; leaving the version placeholder (page shows "latest").\n'
  exit 0
fi

if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then
  echo "error: refusing to stamp non-semver version '$version'" >&2
  exit 1
fi

# Set data-veripkg-version on <html> so app.js can fill the placeholders.
python3 - "$INDEX" "$version" <<'PY'
import re
import sys

path, version = sys.argv[1], sys.argv[2]
html = open(path, encoding="utf-8").read()
if 'data-veripkg-version=' in html:
    html = re.sub(r'data-veripkg-version="[^"]*"', f'data-veripkg-version="{version}"', html, count=1)
else:
    html = html.replace("<html ", f'<html data-veripkg-version="{version}" ', 1)
open(path, "w", encoding="utf-8").write(html)
print(f"Stamped site/index.html with {version}")
PY
