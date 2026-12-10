#!/usr/bin/env bash
# Generate synthesized GitHub Release notes for a given tag or ref.
# Primary source: the matching "## [<tag>]" section in CHANGELOG.md.
# Fallback: groups Conventional Commits since the previous tag if not in CHANGELOG.md.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
REPO_SLUG="${VERIPKG_REPO:-Taresu/veripkg}"

usage() {
  cat <<'EOF'
Usage: ./scripts/release-notes.sh <tag-or-ref>

Extract synthesized release notes from CHANGELOG.md (falling back to Conventional
Commits since the previous tag if <tag-or-ref> is not listed yet) and append
verification instructions plus the GitHub compare link.
EOF
}

if [[ $# -ne 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  usage
  exit $([[ $# -eq 1 ]] && echo 0 || echo 1)
fi

TAG="$1"
CHANGELOG="$REPO_ROOT/CHANGELOG.md"

cd "$REPO_ROOT"

# Find the previous tag in git history.
PREV_TAG=""
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
  PREV_TAG=$(git describe --tags --abbrev=0 "${TAG}^" 2>/dev/null || true)
else
  PREV_TAG=$(git describe --tags --abbrev=0 "$TAG" 2>/dev/null || true)
fi

extract_changelog_section() {
  local file="$1"
  local tag="$2"
  [[ -f "$file" ]] || return 1

  awk -v tag="$tag" '
    BEGIN { in_sec = 0; found = 0 }
    /^## \[/ {
      if (in_sec) exit 0
      line = $0
      sub(/^## \[/, "", line)
      sub(/\].*$/, "", line)
      if (line == tag) {
        in_sec = 1
        found = 1
        next
      }
    }
    in_sec && /^\[[^]]+\]: https?:\/\// { exit 0 }
    in_sec { print }
    END { if (!found) exit 1 }
  ' "$file"
}

trim_blank_edges() {
  awk '
    { lines[NR] = $0 }
    NF { if (!first) first = NR; last = NR }
    END {
      if (!first) exit 0
      for (i = first; i <= last; i++) print lines[i]
    }
  '
}

synthesize_from_commits() {
  local target="$1"
  local prev="$2"
  local range="$target"
  if [[ -n "$prev" ]]; then
    range="${prev}..${target}"
  fi

  local -a breaking=() features=() fixes=() tests=() docs=() other=()
  local re_breaking='^[a-z]+(\([^)]+\))?!:'
  local re_feat='^feat(\([^)]+\))?:'
  local re_fix='^fix(\([^)]+\))?:'
  local re_test='^(test|refactor|perf)(\([^)]+\))?:'
  local re_docs='^(docs|ci|chore|style)(\([^)]+\))?:'
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    local hash="${line%% *}"
    local msg="${line#* }"
    if [[ "$msg" =~ $re_breaking ]]; then
      breaking+=("- ${msg} (\`${hash}\`)")
    elif [[ "$msg" =~ $re_feat ]]; then
      features+=("- ${msg} (\`${hash}\`)")
    elif [[ "$msg" =~ $re_fix ]]; then
      fixes+=("- ${msg} (\`${hash}\`)")
    elif [[ "$msg" =~ $re_test ]]; then
      tests+=("- ${msg} (\`${hash}\`)")
    elif [[ "$msg" =~ $re_docs ]]; then
      docs+=("- ${msg} (\`${hash}\`)")
    else
      other+=("- ${msg} (\`${hash}\`)")
    fi
  done < <(git log --no-merges --format='%h %s' "$range")

  print_group() {
    local title="$1"
    shift
    [[ $# -gt 0 ]] || return 0
    printf '### %s\n\n' "$title"
    printf '%s\n' "$@"
    printf '\n'
  }

  printf 'Synthesized changes since `%s`.\n\n' "${prev:-initial commit}"
  [[ ${#breaking[@]} -gt 0 ]] && print_group "Breaking Changes" "${breaking[@]}"
  [[ ${#features[@]} -gt 0 ]] && print_group "Features" "${features[@]}"
  [[ ${#fixes[@]} -gt 0 ]] && print_group "Fixes" "${fixes[@]}"
  [[ ${#tests[@]} -gt 0 ]] && print_group "Tests & Tooling" "${tests[@]}"
  [[ ${#docs[@]} -gt 0 ]] && print_group "Docs & CI" "${docs[@]}"
  [[ ${#other[@]} -gt 0 ]] && print_group "Other Changes" "${other[@]}"
  return 0
}

BODY=""
if BODY=$(extract_changelog_section "$CHANGELOG" "$TAG" 2>/dev/null | trim_blank_edges) && [[ -n "$BODY" ]]; then
  :
else
  BODY=$(synthesize_from_commits "$TAG" "$PREV_TAG" | trim_blank_edges)
fi

printf '%s\n\n' "$BODY"

printf '### Verify this release\n\n'
printf '```bash\n'
printf 'gh release download %s --repo %s --pattern %s --pattern SHA256SUMS\n' "$TAG" "$REPO_SLUG" "'veripkg_${TAG}_linux_amd64'"
printf 'grep %s SHA256SUMS | sha256sum -c -\n' "'linux_amd64'"
if [[ ! "$TAG" =~ ^v0\.1\. ]]; then
  printf 'gh attestation verify veripkg_%s_linux_amd64 --repo %s   # requires gh >= 2.49\n' "$TAG" "$REPO_SLUG"
fi
printf '```\n\n'

if [[ -n "$PREV_TAG" ]]; then
  printf '**Full Changelog**: https://github.com/%s/compare/%s...%s\n' "$REPO_SLUG" "$PREV_TAG" "$TAG"
else
  printf '**Release Tag**: https://github.com/%s/releases/tag/%s\n' "$REPO_SLUG" "$TAG"
fi
