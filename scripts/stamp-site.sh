#!/usr/bin/env bash
# Stamp the release version into site/index.html for the deployed copy.
#
# The source keeps a placeholder so the repository never carries a stale tag.
# `wrangler deploy` runs this before uploading, so the Live Verifier's install
# snippet points at the version being deployed.
#
# Rules:
# - Version comes from VERIPKG_VERSION, else the exact git tag on HEAD, else the
#   most recent tag reachable from HEAD (the CI case: main is ahead of the last
#   release, so the deployed page advertises the newest shipped version).
# - A version from a fallback is not a clean release match, so uncommitted
#   changes outside site/index.html skip the stamp. site/index.html is excluded
#   because this script itself rewrites it, so running twice stays idempotent.
# - With no version at all, the attribute is removed so the page shows "latest"
#   instead of a stale tag left by an earlier run.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

INDEX="site/index.html"
[[ -f "$INDEX" ]] || { echo "error: $INDEX not found" >&2; exit 1; }

version="${VERIPKG_VERSION:-}"
exact=false
if [[ -z "$version" ]]; then
  # Exact tag on HEAD, ignoring worktree dirtiness: this script dirties
  # index.html on purpose, and `--dirty` would make the second deploy skip.
  version=$(git describe --tags --exact-match HEAD 2>/dev/null || true)
  [[ -n "$version" ]] && exact=true
fi
if [[ -z "$version" ]]; then
  # No release tag on this commit (the usual case on main after a merge).
  # Advertise the newest release reachable from HEAD instead of "latest".
  version=$(git describe --tags --abbrev=0 HEAD 2>/dev/null || true)
fi

if [[ -n "$version" && ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then
  echo "error: refusing to stamp non-semver version '$version'" >&2
  exit 1
fi

# Only tracked modifications count. Untracked files are build artifacts: the
# Cloudflare action installs wrangler with `npm i` in the repo root, which
# creates package.json, package-lock.json and node_modules/ on every deploy.
if [[ -n "$version" ]] && [[ "$exact" != true ]] && [[ -n "$(git status --porcelain --untracked-files=no -- . ":!$INDEX")" ]]; then
  echo "Tracked files other than $INDEX are modified; not stamping $version (tree does not match the tag)." >&2
  version=""
fi

# Set or clear data-veripkg-version on <html>; app.js fills the placeholders.
python3 - "$INDEX" "$version" <<'PY'
import re
import sys

path, version = sys.argv[1], sys.argv[2]
html = open(path, encoding="utf-8").read()
has_attr = 'data-veripkg-version=' in html

if version:
    if has_attr:
        html = re.sub(r'data-veripkg-version="[^"]*"', f'data-veripkg-version="{version}"', html, count=1)
    else:
        html = html.replace("<html ", f'<html data-veripkg-version="{version}" ', 1)
    message = f"Stamped site/index.html with {version}"
else:
    # Drop the attribute so the page renders "latest", never a stale tag.
    html = re.sub(r'\s*data-veripkg-version="[^"]*"', '', html, count=1)
    message = "No release version; site/index.html shows \"latest\" (no tag stamped)."

open(path, "w", encoding="utf-8").write(html)
print(message)
PY
