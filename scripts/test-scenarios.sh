#!/usr/bin/env bash
# End-to-end test scenario runner for veripkg (human- and agent-friendly).
# Runs all behavioral, cryptographic, lifecycle, manifest, CLI, Worker, and Go
# scenarios inside an isolated temporary directory without modifying repo files,
# ~/.gnupg, or ~/.config/veripkg.

set -uo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)

BIN_PATH=""
JSON_MODE=0
LIST_MODE=0
SKIP_GO=0
SKIP_WORKER=0
NO_GPG=0
REQUIRE_GPG=0
REQUIRE_NODE=0
FILTER_GROUPS=""
FILTER_IDS=""

usage() {
  cat <<'EOF'
Usage: ./scripts/test-scenarios.sh [options]

Run all veripkg verification scenarios in an isolated temporary workspace.

Options:
  --bin <path>       Test an existing veripkg binary (instead of building ./cmd/veripkg)
  --group <list>     Run only matching groups (comma-separated or repeated: A..H)
  --only <list>      Run only matching scenario IDs (comma-separated or repeated: e.g. A1,C3,D6)
  --list             List all scenarios and exit without running them
  --json             Emit a machine-readable JSON report to stdout
  --blackbox-only    Run CLI/GnuPG black-box scenarios only (Groups A-F; alias for --skip-go --skip-worker)
  --skip-go          Skip Group H (gofmt, go vet, go test -race)
  --skip-worker      Skip Group G (Cloudflare Worker syntax and unit tests)
  --no-worker        Alias for --skip-worker
  --no-gpg           Skip GnuPG-dependent scenarios
  --require-gpg      Fail if gpg is not available
  --require-node     Fail if node is not available
  -h, --help         Show this help message
EOF
}

append_csv() {
  local current="$1"
  local add="$2"
  if [[ -z "$current" ]]; then
    printf '%s' "$add"
  else
    printf '%s,%s' "$current" "$add"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      [[ $# -ge 2 ]] || { echo "error: --bin requires a path" >&2; exit 1; }
      BIN_PATH="$2"
      shift 2
      ;;
    --group)
      [[ $# -ge 2 ]] || { echo "error: --group requires an argument" >&2; exit 1; }
      FILTER_GROUPS=$(append_csv "$FILTER_GROUPS" "$2")
      shift 2
      ;;
    --only)
      [[ $# -ge 2 ]] || { echo "error: --only requires an argument" >&2; exit 1; }
      FILTER_IDS=$(append_csv "$FILTER_IDS" "$2")
      shift 2
      ;;
    --list)
      LIST_MODE=1
      shift
      ;;
    --json)
      JSON_MODE=1
      shift
      ;;
    --blackbox-only)
      SKIP_GO=1
      SKIP_WORKER=1
      shift
      ;;
    --skip-go)
      SKIP_GO=1
      shift
      ;;
    --skip-worker|--no-worker)
      SKIP_WORKER=1
      shift
      ;;
    --no-gpg)
      NO_GPG=1
      shift
      ;;
    --require-gpg)
      REQUIRE_GPG=1
      shift
      ;;
    --require-node)
      REQUIRE_NODE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown flag: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Color palette (TTY-aware, honoring NO_COLOR and CLICOLOR_FORCE).
USE_COLOR=0
if [[ "$JSON_MODE" -eq 0 && "$LIST_MODE" -eq 0 ]]; then
  if [[ -n "${CLICOLOR_FORCE:-}" && "${CLICOLOR_FORCE}" != "0" ]]; then
    USE_COLOR=1
  elif [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" ]]; then
    USE_COLOR=1
  fi
fi

if [[ "$USE_COLOR" -eq 1 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_GREEN=$'\033[1;32m'
  C_RED=$'\033[1;31m'
  C_YELLOW=$'\033[1;33m'
  C_CYAN=$'\033[1;36m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_GREEN="" C_RED="" C_YELLOW="" C_CYAN=""
fi

# Portable helpers ------------------------------------------------------------

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found" >&2
    return 1
  fi
}

json_escape() {
  awk 'BEGIN { ORS="" }
  {
    gsub(/\\/, "\\\\")
    gsub(/"/, "\\\"")
    gsub(/\t/, "\\t")
    gsub(/\r/, "\\r")
    if (NR > 1) printf "\\n"
    printf "%s", $0
  }'
}

validate_json_with() {
  local json_text="$1"
  local expr="$2"
  if command -v python3 >/dev/null 2>&1; then
    JSON_INPUT="$json_text" python3 -c "
import json, os, sys
data = json.loads(os.environ['JSON_INPUT'])
$expr
" 2>/dev/null
    return $?
  elif command -v node >/dev/null 2>&1; then
    JSON_INPUT="$json_text" node -e "
const data = JSON.parse(process.env.JSON_INPUT);
const pyTrue = true, pyFalse = false;
if (!($NODE_EXPR)) process.exit(1);
" 2>/dev/null
    return $?
  fi
  return 0
}

contains() {
  local haystack="$1"
  local needle="$2"
  [[ "$haystack" == *"$needle"* ]]
}

# Scenario registry -----------------------------------------------------------

declare -a SCENARIO_IDS=()
declare -a SCENARIO_GROUPS=()
declare -a SCENARIO_TITLES=()
declare -a SCENARIO_NEEDS_GPG=()

register_scenario() {
  SCENARIO_IDS+=("$1")
  SCENARIO_GROUPS+=("$2")
  SCENARIO_TITLES+=("$3")
  SCENARIO_NEEDS_GPG+=("${4:-0}")
}

# Group A: Trust Tiers & Core Invariant
register_scenario A1 A "VERIFIED (signed) happy path (RSA-3072 + SHA-256)" 1
register_scenario A2 A "VERIFIED (pinned hash) happy path (--hash)" 0
register_scenario A3 A "Refusal with no trusted source (exit 2)" 0
register_scenario A4 A "--min-tier signed refuses pinned --hash (exit 2)" 0
register_scenario A5 A "--min-tier signed accepts valid signed sums (exit 0)" 1
register_scenario A6 A "--sums without --sig refuses (exit 2)" 0
register_scenario A7 A "Custom --name lookup in SHA256SUMS (match passes, missing refuses)" 1

# Group B: Tampering, Downgrade & Attack Resistance
register_scenario B1 B "Tampered artifact bytes fail signed verification (exit 2)" 1
register_scenario B2 B "Tampered SHA256SUMS after signing fails (exit 2)" 1
register_scenario B3 B "Corrupted detached signature fails (exit 2)" 1
register_scenario B4 B "No silent downgrade (CLI): broken sig + matching --hash refuses (exit 2)" 1
register_scenario B5 B "No silent downgrade (Manifest): pinned signed entry with broken sig refuses (exit 2)" 1
register_scenario B6 B "Valid signed sums with mismatched --hash refuses (exit 2)" 1
register_scenario B7 B "Wrong pinned --hash refuses (exit 2)" 0
register_scenario B8 B "Untrusted signer refuses (exit 2)" 1
register_scenario B9 B "Mismatched --key full fingerprint refuses (exit 2)" 1

# Group C: Crypto Algorithms & --crypto-policy (real GnuPG)
register_scenario C1 C "Reject weak RSA-1024 + SHA-256 across all policies (exit 2)" 1
register_scenario C2 C "Reject weak DSA-2048 + SHA-256 across all policies (exit 2)" 1
register_scenario C3 C "Reject weak SHA-1 digest on RSA-3072 across all policies (exit 2)" 1
register_scenario C4 C "RSA-2048: passes standard with note, refused by strict/pq (no --hash fallback)" 1
register_scenario C5 C "Ed25519: passes standard with note, refused by strict/pq" 1
register_scenario C6 C "ECDSA P-256: passes standard with note, refused by strict/pq" 1
register_scenario C7 C "RSA-3072 + SHA-256: passes standard/strict cleanly, refused by pq" 1
register_scenario C8 C "ECDSA P-384 + SHA-384: passes standard/strict cleanly, refused by pq" 1

# Group D: Key Lifecycle & Keystore Safety
register_scenario D1 D "trust-key --expect-fingerprint succeeds and keys shows algorithm tag" 1
register_scenario D2 D "trust-key --expect-fingerprint mismatch fails (exit 1) and leaves keystore empty" 1
register_scenario D3 D "Remote HTTPS trust-key without --expect-fingerprint fails (exit 1)" 0
register_scenario D4 D "Multi-key bundle requires --allow-multi and imports all keys when enabled" 1
register_scenario D5 D "untrust-key rejects short key ID, removes full fingerprint, verify refuses afterward" 1
register_scenario D6 D "Revoked key certificate is recorded, shown as [REVOKED], and refused on verify" 1
register_scenario D7 D "Expired key is refused as new trust and shown [EXPIRED] / refused after expiry" 1

# Group E: Manifest Workflow & Path Safety
register_scenario E1 E "pin refuses unverified artifact and does not write manifest" 0
register_scenario E2 E "pin --hash creates veripkg.json and bare verify passes" 0
register_scenario E3 E "pin --crypto-policy strict persists policy and re-check passes" 1
register_scenario E4 E "Manifest re-check refuses tampered artifact (exit 2)" 0
register_scenario E5 E "Manifest rejects ../ path traversal and absolute paths (exit 1)" 0
register_scenario E6 E "Bare verify on missing or empty manifest returns operational error (exit 1)" 0

# Group F: CLI Contract, Flags, Output Modes & Operational Errors
register_scenario F1 F "Interspersed flags (positional-first order) work across all subcommands" 1
register_scenario F2 F "--json emits valid structured fields (alg, hash, key, advisory)" 1
register_scenario F3 F "NO_COLOR=1 emits zero ANSI escape bytes" 0
register_scenario F4 F "Operational errors consistently return exit code 1" 0

# Group G: Cloudflare Worker & Site Security
register_scenario G1 G "Cloudflare Worker syntax check and unit security tests" 0
register_scenario G2 G "Site version stamp fills the install placeholder and rejects bad input" 0

# Group H: Go Unit, Race, Static & Post-Quantum Suite
register_scenario H1 H "Go formatting, vet, race tests, and RFC 9580 v6 PQC suite" 0

should_run() {
  local id="$1"
  local group="$2"
  if [[ "$group" == "G" && "$SKIP_WORKER" -eq 1 ]]; then
    return 1
  fi
  if [[ "$group" == "H" && "$SKIP_GO" -eq 1 ]]; then
    return 1
  fi
  if [[ -n "$FILTER_GROUPS" ]]; then
    local g_upper=",${FILTER_GROUPS^^},"
    if [[ "$g_upper" != *",${group},"* ]]; then
      return 1
    fi
  fi
  if [[ -n "$FILTER_IDS" ]]; then
    local id_upper=",${FILTER_IDS^^},"
    if [[ "$id_upper" != *",${id},"* ]]; then
      return 1
    fi
  fi
  return 0
}

if [[ "$LIST_MODE" -eq 1 ]]; then
  for i in "${!SCENARIO_IDS[@]}"; do
    id="${SCENARIO_IDS[$i]}"
    grp="${SCENARIO_GROUPS[$i]}"
    title="${SCENARIO_TITLES[$i]}"
    if should_run "$id" "$grp"; then
      printf '%-4s [%s] %s\n' "$id" "$grp" "$title"
    fi
  done
  exit 0
fi

# Workspace & tool readiness --------------------------------------------------

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/veripkg-scenarios.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$WORK_DIR/keys" "$WORK_DIR/runs" "$WORK_DIR/logs"

HAS_GPG=0
if [[ "$NO_GPG" -eq 0 ]] && command -v gpg >/dev/null 2>&1; then
  HAS_GPG=1
fi
if [[ "$REQUIRE_GPG" -eq 1 && "$HAS_GPG" -eq 0 ]]; then
  echo "error: gpg is required (--require-gpg) but unavailable or disabled" >&2
  exit 1
fi

HAS_NODE=0
if command -v node >/dev/null 2>&1; then
  HAS_NODE=1
fi
if [[ "$REQUIRE_NODE" -eq 1 && "$HAS_NODE" -eq 0 ]]; then
  echo "error: node is required (--require-node) but not found" >&2
  exit 1
fi

# Resolve binary under test (build from source unless --bin was provided).
if [[ -n "$BIN_PATH" ]]; then
  if [[ ! -x "$BIN_PATH" ]]; then
    echo "error: --bin $BIN_PATH is not executable" >&2
    exit 1
  fi
  VERIPKG_BIN=$(cd -- "$(dirname -- "$BIN_PATH")" && pwd)/$(basename -- "$BIN_PATH")
else
  VERIPKG_BIN="$WORK_DIR/veripkg"
  if ! (cd "$REPO_ROOT" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go build -o "$VERIPKG_BIN" ./cmd/veripkg >"$WORK_DIR/logs/build.log" 2>&1); then
    echo "error: failed to build ./cmd/veripkg:" >&2
    cat "$WORK_DIR/logs/build.log" >&2
    exit 1
  fi
fi

# Shared test artifact + baseline SHA-256.
BASE_ARTIFACT="$WORK_DIR/app-1.0.0.tar.gz"
printf 'veripkg-scenario-fixture-payload-v1\n' > "$BASE_ARTIFACT"
BASE_HASH=$(sha256_of "$BASE_ARTIFACT")
BASE_SUMS_TEXT="$BASE_HASH  app-1.0.0.tar.gz"

# Lazy GnuPG key fixture helpers ----------------------------------------------

# ensure_gpg_key <kind> creates a reusable key directory under $WORK_DIR/keys/<kind>
# containing:
#   gnupg/ (chmod 700), fpr (text), pub.asc, sums, sums.asc
ensure_gpg_key() {
  local kind="$1"
  local kdir="$WORK_DIR/keys/$kind"
  if [[ -f "$kdir/fpr" ]]; then
    return 0
  fi
  mkdir -p "$kdir/gnupg"
  chmod 700 "$kdir/gnupg"

  local gen_params=""
  local gen_extra=""
  local sign_extra=""
  case "$kind" in
    rsa3072)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 3072\nName-Real: VeriPkg RSA3072\nName-Email: rsa3072@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    rsa3072_alt)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 3072\nName-Real: VeriPkg RSA3072 Alt\nName-Email: rsa3072-alt@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    rsa1024)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 1024\nName-Real: VeriPkg RSA1024\nName-Email: rsa1024@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    dsa2048)
      gen_params=$'%no-protection\nKey-Type: DSA\nKey-Length: 2048\nName-Real: VeriPkg DSA2048\nName-Email: dsa2048@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    rsa2048)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 2048\nName-Real: VeriPkg RSA2048\nName-Email: rsa2048@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    ed25519)
      gen_params=$'%no-protection\nKey-Type: EDDSA\nKey-Curve: ed25519\nName-Real: VeriPkg Ed25519\nName-Email: ed25519@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    p256)
      gen_params=$'%no-protection\nKey-Type: ECDSA\nKey-Curve: nistp256\nName-Real: VeriPkg P256\nName-Email: p256@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    p384)
      gen_params=$'%no-protection\nKey-Type: ECDSA\nKey-Curve: nistp384\nName-Real: VeriPkg P384\nName-Email: p384@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA384"
      ;;
    rsa3072_sha1)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 3072\nName-Real: VeriPkg RSA3072 SHA1\nName-Email: sha1@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA1 --allow-weak-digest-algos"
      ;;
    rsa3072_revoked)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 3072\nName-Real: VeriPkg Revoked\nName-Email: revoked@example.invalid\nExpire-Date: 0'
      sign_extra="--digest-algo SHA256"
      ;;
    rsa3072_expired)
      gen_params=$'%no-protection\nKey-Type: RSA\nKey-Length: 3072\nName-Real: VeriPkg Expired\nName-Email: expired@example.invalid\nExpire-Date: 1d'
      gen_extra="--faked-system-time 20200101T000000"
      sign_extra="--faked-system-time 20200101T010000 --digest-algo SHA256"
      ;;
    *)
      echo "unknown key kind: $kind" >&2
      return 1
      ;;
  esac

  printf '%s\n' "$gen_params" > "$kdir/gen.params"
  if ! GNUPGHOME="$kdir/gnupg" gpg --batch --pinentry-mode loopback $gen_extra --gen-key "$kdir/gen.params" >"$kdir/gen.log" 2>&1; then
    cat "$kdir/gen.log" >&2
    return 1
  fi

  local fpr
  fpr=$(GNUPGHOME="$kdir/gnupg" gpg --with-colons --list-keys 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
  if [[ -z "$fpr" ]]; then
    echo "failed to read fingerprint for $kind" >&2
    return 1
  fi
  printf '%s' "$fpr" > "$kdir/fpr"
  GNUPGHOME="$kdir/gnupg" gpg --armor --export "$fpr" > "$kdir/pub.asc" 2>/dev/null

  printf '%s\n' "$BASE_SUMS_TEXT" > "$kdir/sums"
  if ! GNUPGHOME="$kdir/gnupg" gpg --batch --yes --pinentry-mode loopback $sign_extra --armor --detach-sign --output "$kdir/sums.asc" "$kdir/sums" >"$kdir/sign.log" 2>&1; then
    cat "$kdir/sign.log" >&2
    return 1
  fi

  if [[ "$kind" == "rsa3072_revoked" ]]; then
    if ! printf 'y\n0\ncompromised key test\n\ny\n' \
      | GNUPGHOME="$kdir/gnupg" gpg --no-tty --command-fd 0 --pinentry-mode loopback --gen-revoke "$fpr" >"$kdir/rev.asc" 2>"$kdir/rev.log"; then
      fail "rsa3072_revoked gen-revoke failed: $(cat "$kdir/rev.log" | tr '\n' ' ')"
      return 1
    fi
    if ! GNUPGHOME="$kdir/gnupg" gpg --batch --yes --import "$kdir/rev.asc" >>"$kdir/rev.log" 2>&1; then
      fail "rsa3072_revoked import failed: $(cat "$kdir/rev.log" | tr '\n' ' ')"
      return 1
    fi
    GNUPGHOME="$kdir/gnupg" gpg --armor --export "$fpr" > "$kdir/pub_revoked.asc" 2>/dev/null
  fi
}

# Run tracking & CLI wrapper --------------------------------------------------

FAIL_REASON=""
LAST_RC=0
LAST_OUT=""
LAST_ERR=""

fail() {
  FAIL_REASON="$1"
  return 1
}

run_cli() {
  local out_file="$WORK_DIR/last_out.txt"
  local err_file="$WORK_DIR/last_err.txt"
  NO_COLOR=1 "$VERIPKG_BIN" "$@" >"$out_file" 2>"$err_file"
  LAST_RC=$?
  LAST_OUT=$(cat "$out_file")
  LAST_ERR=$(cat "$err_file")
}

run_cli_raw() {
  local out_file="$WORK_DIR/last_out.txt"
  local err_file="$WORK_DIR/last_err.txt"
  "$VERIPKG_BIN" "$@" >"$out_file" 2>"$err_file"
  LAST_RC=$?
  LAST_OUT=$(cat "$out_file")
  LAST_ERR=$(cat "$err_file")
}

expect_rc() {
  local want="$1"
  local label="$2"
  if [[ "$LAST_RC" -ne "$want" ]]; then
    fail "$label: expected exit $want, got $LAST_RC (out: ${LAST_OUT//$'\n'/ } | err: ${LAST_ERR//$'\n'/ })"
    return 1
  fi
}

expect_out_contains() {
  local needle="$1"
  local label="$2"
  if ! contains "$LAST_OUT" "$needle"; then
    fail "$label: stdout missing '$needle' (got: ${LAST_OUT//$'\n'/ })"
    return 1
  fi
}

expect_out_not_contains() {
  local needle="$1"
  local label="$2"
  if contains "$LAST_OUT" "$needle"; then
    fail "$label: stdout unexpectedly contained '$needle'"
    return 1
  fi
}

expect_err_contains() {
  local needle="$1"
  local label="$2"
  if ! contains "$LAST_ERR" "$needle"; then
    fail "$label: stderr missing '$needle' (got: ${LAST_ERR//$'\n'/ })"
    return 1
  fi
}

new_cfg() {
  local dir
  dir=$(mktemp -d "$WORK_DIR/runs/cfg.XXXXXX")
  printf '%s' "$dir"
}

trust_fixture_key() {
  local cfg="$1"
  local kind="$2"
  local kdir="$WORK_DIR/keys/$kind"
  local fpr
  fpr=$(cat "$kdir/fpr")
  run_cli trust-key --config "$cfg" --expect-fingerprint "$fpr" "$kdir/pub.asc"
  expect_rc 0 "trust-key ($kind)"
}

# Individual Scenario Implementations -----------------------------------------

# --- Group A ---

scenario_A1() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 0 "A1 verify" || return 1
  expect_out_contains "VERIFIED (signed)" "A1 tier" || return 1
  expect_out_contains "rsa-3072 / sha256" "A1 alg" || return 1
}

scenario_A2() {
  local cfg; cfg=$(new_cfg)
  run_cli verify --config "$cfg" --hash "$BASE_HASH" "$BASE_ARTIFACT"
  expect_rc 0 "A2 verify" || return 1
  expect_out_contains "VERIFIED (pinned hash)" "A2 tier" || return 1
}

scenario_A3() {
  local cfg; cfg=$(new_cfg)
  run_cli verify --config "$cfg" "$BASE_ARTIFACT"
  expect_rc 2 "A3 no-source" || return 1
  expect_out_contains "UNVERIFIED" "A3 tier" || return 1
}

scenario_A4() {
  local cfg; cfg=$(new_cfg)
  run_cli verify --config "$cfg" --min-tier signed --hash "$BASE_HASH" "$BASE_ARTIFACT"
  expect_rc 2 "A4 min-tier signed with hash" || return 1
  expect_out_contains "UNVERIFIED" "A4 tier" || return 1
}

scenario_A5() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --min-tier signed --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 0 "A5 min-tier signed" || return 1
  expect_out_contains "VERIFIED (signed)" "A5 tier" || return 1
}

scenario_A6() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  run_cli verify --config "$cfg" --sums "$kdir/sums" "$BASE_ARTIFACT"
  expect_rc 2 "A6 sums without sig" || return 1
  expect_out_contains "UNVERIFIED" "A6 tier" || return 1
  expect_out_contains "--sums/--sig" "A6 names the missing --sig" || return 1
}

scenario_A7() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/a7"
  mkdir -p "$sdir"
  cp "$BASE_ARTIFACT" "$sdir/local-download.tar.gz"
  printf '%s  upstream-release.tar.gz\n' "$BASE_HASH" > "$sdir/SHA256SUMS"
  GNUPGHOME="$kdir/gnupg" gpg --batch --yes --pinentry-mode loopback --digest-algo SHA256 \
    --armor --detach-sign --output "$sdir/SHA256SUMS.asc" "$sdir/SHA256SUMS" >/dev/null 2>&1 || { fail "A7 sign"; return 1; }
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --sums "$sdir/SHA256SUMS" --sig "$sdir/SHA256SUMS.asc" --name "upstream-release.tar.gz" "$sdir/local-download.tar.gz"
  expect_rc 0 "A7 matching --name" || return 1
  expect_out_contains "VERIFIED (signed)" "A7 tier" || return 1

  run_cli verify --config "$cfg" --sums "$sdir/SHA256SUMS" --sig "$sdir/SHA256SUMS.asc" --name "missing.tar.gz" "$sdir/local-download.tar.gz"
  expect_rc 2 "A7 missing --name" || return 1
  expect_out_contains "UNVERIFIED" "A7 missing tier" || return 1
}

# --- Group B ---

scenario_B1() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/b1"
  mkdir -p "$sdir"
  printf 'tampered payload\n' > "$sdir/app-1.0.0.tar.gz"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$sdir/app-1.0.0.tar.gz"
  expect_rc 2 "B1 tampered artifact" || return 1
  expect_out_contains "UNVERIFIED" "B1 tier" || return 1
}

scenario_B2() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/b2"
  mkdir -p "$sdir"
  printf '%s  other-file.tar.gz\n' "$BASE_HASH" > "$sdir/SHA256SUMS"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --sums "$sdir/SHA256SUMS" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "B2 tampered sums" || return 1
  expect_out_contains "UNVERIFIED" "B2 tier" || return 1
}

scenario_B3() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/b3"
  mkdir -p "$sdir"
  printf 'corrupted signature bytes\n' > "$sdir/bad.asc"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$sdir/bad.asc" "$BASE_ARTIFACT"
  expect_rc 2 "B3 corrupted sig" || return 1
  expect_out_contains "UNVERIFIED" "B3 tier" || return 1
}

scenario_B4() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/b4"
  mkdir -p "$sdir"
  printf 'invalid sig\n' > "$sdir/bad.asc"
  trust_fixture_key "$cfg" rsa3072 || return 1

  # Must NOT fall back silently to matching --hash.
  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$sdir/bad.asc" --hash "$BASE_HASH" "$BASE_ARTIFACT"
  expect_rc 2 "B4 no silent downgrade" || return 1
  expect_out_contains "UNVERIFIED" "B4 tier" || return 1
}

scenario_B5() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/b5"
  mkdir -p "$sdir"
  cp "$BASE_ARTIFACT" "$sdir/app-1.0.0.tar.gz"
  cp "$kdir/sums" "$sdir/SHA256SUMS"
  cp "$kdir/sums.asc" "$sdir/SHA256SUMS.asc"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli pin --config "$cfg" --manifest "$sdir/veripkg.json" --sums "$sdir/SHA256SUMS" --sig "$sdir/SHA256SUMS.asc" app "$sdir/app-1.0.0.tar.gz"
  expect_rc 0 "B5 initial signed pin" || return 1

  printf 'tampered signature\n' > "$sdir/SHA256SUMS.asc"
  run_cli verify --config "$cfg" --manifest "$sdir/veripkg.json"
  expect_rc 2 "B5 manifest recheck refuses" || return 1
  expect_out_contains "UNVERIFIED" "B5 tier" || return 1
}

scenario_B6() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  trust_fixture_key "$cfg" rsa3072 || return 1
  local wrong_hash="0000000000000000000000000000000000000000000000000000000000000000"

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" --hash "$wrong_hash" "$BASE_ARTIFACT"
  expect_rc 2 "B6 signed valid + wrong hash" || return 1
  expect_out_contains "UNVERIFIED" "B6 tier" || return 1
}

scenario_B7() {
  local cfg; cfg=$(new_cfg)
  local wrong_hash="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  run_cli verify --config "$cfg" --hash "$wrong_hash" "$BASE_ARTIFACT"
  expect_rc 2 "B7 wrong pinned hash" || return 1
  expect_out_contains "UNVERIFIED" "B7 tier" || return 1
}

scenario_B8() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  # Intentionally do NOT call trust-key.
  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "B8 untrusted key" || return 1
  expect_out_contains "UNVERIFIED" "B8 tier" || return 1
}

scenario_B9() {
  ensure_gpg_key rsa3072 || return 1
  ensure_gpg_key rsa3072_alt || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local alt_fpr; alt_fpr=$(cat "$WORK_DIR/keys/rsa3072_alt/fpr")
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" --key "$alt_fpr" "$BASE_ARTIFACT"
  expect_rc 2 "B9 wrong --key" || return 1
  expect_out_contains "UNVERIFIED" "B9 tier" || return 1
}

# --- Group C ---

check_weak_rejected() {
  local id="$1"
  local kind="$2"
  ensure_gpg_key "$kind" || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/$kind"
  trust_fixture_key "$cfg" "$kind" || return 1

  for policy in standard strict pq; do
    run_cli verify --config "$cfg" --min-tier signed --crypto-policy "$policy" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
    expect_rc 2 "$id ($kind policy=$policy)" || return 1
    expect_out_contains "weak algorithm" "$id reason" || return 1
  done
}

check_advisory_policy_tier() {
  local id="$1"
  local kind="$2"
  local alg_label="$3"
  ensure_gpg_key "$kind" || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/$kind"
  trust_fixture_key "$cfg" "$kind" || return 1

  run_cli verify --config "$cfg" --min-tier signed --crypto-policy standard --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 0 "$id standard" || return 1
  expect_out_contains "$alg_label" "$id alg" || return 1
  expect_out_contains "note" "$id advisory note" || return 1

  # strict must refuse and NEVER silently fall back to --hash.
  run_cli verify --config "$cfg" --min-tier signed --crypto-policy strict --hash "$BASE_HASH" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "$id strict" || return 1
  expect_out_contains "does not satisfy --crypto-policy strict" "$id strict reason" || return 1

  run_cli verify --config "$cfg" --min-tier signed --crypto-policy pq --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "$id pq" || return 1
}

check_strong_classical_tier() {
  local id="$1"
  local kind="$2"
  local alg_label="$3"
  ensure_gpg_key "$kind" || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/$kind"
  trust_fixture_key "$cfg" "$kind" || return 1

  for policy in standard strict; do
    run_cli verify --config "$cfg" --min-tier signed --crypto-policy "$policy" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
    expect_rc 0 "$id $policy" || return 1
    expect_out_contains "$alg_label" "$id alg" || return 1
    expect_out_not_contains "note" "$id no advisory" || return 1
  done

  run_cli verify --config "$cfg" --min-tier signed --crypto-policy pq --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "$id pq" || return 1
}

scenario_C1() { check_weak_rejected C1 rsa1024; }
scenario_C2() { check_weak_rejected C2 dsa2048; }
scenario_C3() { check_weak_rejected C3 rsa3072_sha1; }
scenario_C4() { check_advisory_policy_tier C4 rsa2048 "rsa-2048 / sha256"; }
scenario_C5() { check_advisory_policy_tier C5 ed25519 "ed25519 / sha256"; }
scenario_C6() { check_advisory_policy_tier C6 p256 "ecdsa-p256 / sha256"; }
scenario_C7() { check_strong_classical_tier C7 rsa3072 "rsa-3072 / sha256"; }
scenario_C8() { check_strong_classical_tier C8 p384 "ecdsa-p384 / sha384"; }

# --- Group D ---

scenario_D1() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local fpr; fpr=$(cat "$WORK_DIR/keys/rsa3072/fpr")
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli keys --config "$cfg"
  expect_rc 0 "D1 keys" || return 1
  expect_out_contains "$fpr" "D1 fpr" || return 1
  expect_out_contains "[rsa-3072]" "D1 alg tag" || return 1
}

scenario_D2() {
  ensure_gpg_key rsa3072 || return 1
  ensure_gpg_key rsa3072_alt || return 1
  local cfg; cfg=$(new_cfg)
  local alt_fpr; alt_fpr=$(cat "$WORK_DIR/keys/rsa3072_alt/fpr")

  run_cli trust-key --config "$cfg" --expect-fingerprint "$alt_fpr" "$WORK_DIR/keys/rsa3072/pub.asc"
  expect_rc 1 "D2 mismatch expect-fingerprint" || return 1

  run_cli keys --config "$cfg"
  expect_rc 0 "D2 keys empty" || return 1
  expect_out_contains "no trusted keys" "D2 keystore empty" || return 1
}

scenario_D3() {
  local cfg; cfg=$(new_cfg)
  run_cli trust-key --config "$cfg" "https://example.invalid/key.asc"
  expect_rc 1 "D3 remote trust-key without expect-fingerprint" || return 1
  expect_err_contains "expect-fingerprint" "D3 stderr" || return 1
}

scenario_D4() {
  ensure_gpg_key rsa3072 || return 1
  ensure_gpg_key rsa3072_alt || return 1
  local cfg; cfg=$(new_cfg)
  local sdir="$WORK_DIR/runs/d4"
  mkdir -p "$sdir/gnupg"
  chmod 700 "$sdir/gnupg"
  local bundle="$sdir/multi.asc"
  GNUPGHOME="$sdir/gnupg" gpg --batch --quiet --import "$WORK_DIR/keys/rsa3072/pub.asc" "$WORK_DIR/keys/rsa3072_alt/pub.asc" >/dev/null 2>&1
  GNUPGHOME="$sdir/gnupg" gpg --armor --export > "$bundle" 2>/dev/null

  run_cli trust-key --config "$cfg" "$bundle"
  expect_rc 1 "D4 bundle without --allow-multi" || return 1
  expect_err_contains "allow-multi" "D4 stderr" || return 1

  run_cli trust-key --config "$cfg" --allow-multi "$bundle"
  expect_rc 0 "D4 bundle with --allow-multi" || return 1

  local f1; f1=$(cat "$WORK_DIR/keys/rsa3072/fpr")
  local f2; f2=$(cat "$WORK_DIR/keys/rsa3072_alt/fpr")
  run_cli keys --config "$cfg"
  expect_out_contains "$f1" "D4 first key" || return 1
  expect_out_contains "$f2" "D4 second key" || return 1
}

scenario_D5() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local fpr; fpr=$(cat "$kdir/fpr")
  local short_id="${fpr: -8}"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli untrust-key --config "$cfg" "$short_id"
  expect_rc 1 "D5 short key ID rejected" || return 1

  run_cli untrust-key --config "$cfg" "$fpr"
  expect_rc 0 "D5 untrust full fpr" || return 1

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "D5 verify after untrust refuses" || return 1
}

scenario_D6() {
  ensure_gpg_key rsa3072_revoked || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072_revoked"
  local fpr; fpr=$(cat "$kdir/fpr")

  # Brand-new revoked key must be refused outright.
  local cfg_fresh; cfg_fresh=$(new_cfg)
  run_cli trust-key --config "$cfg_fresh" "$kdir/pub_revoked.asc"
  expect_rc 1 "D6 new revoked key refused" || return 1

  # Pre-trusted key updated with its revocation certificate records revocation and refuses verify.
  trust_fixture_key "$cfg" rsa3072_revoked || return 1
  run_cli trust-key --config "$cfg" "$kdir/pub_revoked.asc"
  expect_rc 0 "D6 record revocation on trusted key" || return 1
  expect_out_contains "recorded revocation" "D6 revocation output" || return 1

  run_cli keys --config "$cfg"
  expect_rc 0 "D6 keys" || return 1
  expect_out_contains "$fpr" "D6 fpr" || return 1
  expect_out_contains "[REVOKED]" "D6 [REVOKED] tag" || return 1

  run_cli verify --config "$cfg" --sums "$kdir/sums" --sig "$kdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "D6 verify revoked key" || return 1
  expect_out_contains "REVOKED" "D6 verify REVOKED reason" || return 1
}

scenario_D7() {
  ensure_gpg_key rsa3072_expired || return 1
  local kdir="$WORK_DIR/keys/rsa3072_expired"
  local fpr; fpr=$(cat "$kdir/fpr")

  # Trusting an already-expired key must be refused.
  local cfg_fresh; cfg_fresh=$(new_cfg)
  run_cli trust-key --config "$cfg_fresh" "$kdir/pub.asc"
  expect_rc 1 "D7 expired key refused by trust-key" || return 1
  expect_err_contains "expired" "D7 trust-key stderr" || return 1

  # Generate a short-lived key, trust while valid, then wait for expiry.
  # Ed25519 generates near-instantly (RSA prime search can eat the whole
  # lifetime under load), and the 10s window leaves headroom for a busy runner;
  # we then sleep until the expiry gpg actually recorded, not a fixed delay.
  local sdir="$WORK_DIR/runs/d7"
  mkdir -p "$sdir/gnupg" "$sdir/cfg"
  chmod 700 "$sdir/gnupg"
  cat > "$sdir/gen.params" <<'EOF'
%no-protection
Key-Type: EDDSA
Key-Curve: ed25519
Name-Real: VeriPkg ShortLived
Name-Email: shortlived@example.invalid
Expire-Date: seconds=10
EOF
  GNUPGHOME="$sdir/gnupg" gpg --batch --pinentry-mode loopback --gen-key "$sdir/gen.params" >"$sdir/gen.log" 2>&1 \
    || { fail "D7 short-lived keygen failed"; return 1; }
  local short_fpr
  short_fpr=$(GNUPGHOME="$sdir/gnupg" gpg --with-colons --list-keys 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
  local short_exp
  short_exp=$(GNUPGHOME="$sdir/gnupg" gpg --with-colons --list-keys 2>/dev/null | awk -F: '/^pub:/ {print $7; exit}')
  [[ "$short_exp" =~ ^[0-9]+$ ]] || { fail "D7 could not read short-lived key expiry"; return 1; }
  GNUPGHOME="$sdir/gnupg" gpg --armor --export "$short_fpr" > "$sdir/pub.asc" 2>/dev/null
  printf '%s\n' "$BASE_SUMS_TEXT" > "$sdir/sums"
  GNUPGHOME="$sdir/gnupg" gpg --batch --yes --pinentry-mode loopback --digest-algo SHA256 --armor --detach-sign --output "$sdir/sums.asc" "$sdir/sums" >"$sdir/sign.log" 2>&1 \
    || { fail "D7 short-lived sign failed"; return 1; }

  run_cli trust-key --config "$sdir/cfg" --expect-fingerprint "$short_fpr" "$sdir/pub.asc"
  expect_rc 0 "D7 trust while valid" || return 1

  local wait_s=$(( short_exp - $(date +%s) + 1 ))
  (( wait_s > 0 )) && sleep "$wait_s"

  run_cli keys --config "$sdir/cfg"
  expect_rc 0 "D7 keys after expiry" || return 1
  expect_out_contains "[EXPIRED]" "D7 [EXPIRED] tag" || return 1

  run_cli verify --config "$sdir/cfg" --sums "$sdir/sums" --sig "$sdir/sums.asc" "$BASE_ARTIFACT"
  expect_rc 2 "D7 verify expired key" || return 1
  expect_out_contains "expired" "D7 verify expired reason" || return 1
}

# --- Group E ---

scenario_E1() {
  local cfg; cfg=$(new_cfg)
  local sdir="$WORK_DIR/runs/e1"
  mkdir -p "$sdir"
  local mani="$sdir/veripkg.json"
  local bad_hash="0000000000000000000000000000000000000000000000000000000000000000"

  run_cli pin --config "$cfg" --manifest "$mani" --hash "$bad_hash" app "$BASE_ARTIFACT"
  expect_rc 2 "E1 pin wrong hash" || return 1
  if [[ -e "$mani" ]]; then
    fail "E1: refused pin unexpectedly created $mani"
    return 1
  fi
}

scenario_E2() {
  local cfg; cfg=$(new_cfg)
  local sdir="$WORK_DIR/runs/e2"
  mkdir -p "$sdir"
  cp "$BASE_ARTIFACT" "$sdir/app.tar.gz"
  local mani="$sdir/veripkg.json"

  run_cli pin --config "$cfg" --manifest "$mani" --hash "$BASE_HASH" app "$sdir/app.tar.gz"
  expect_rc 0 "E2 pin hash" || return 1
  [[ -f "$mani" ]] || { fail "E2: manifest not created"; return 1; }

  run_cli verify --config "$cfg" --manifest "$mani"
  expect_rc 0 "E2 bare verify" || return 1
  expect_out_contains "VERIFIED (pinned hash)" "E2 tier" || return 1
}

scenario_E3() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local sdir="$WORK_DIR/runs/e3"
  mkdir -p "$sdir"
  cp "$BASE_ARTIFACT" "$sdir/app-1.0.0.tar.gz"
  local mani="$sdir/veripkg.json"
  trust_fixture_key "$cfg" rsa3072 || return 1

  run_cli pin --config "$cfg" --manifest "$mani" --crypto-policy strict --sums "$kdir/sums" --sig "$kdir/sums.asc" app "$sdir/app-1.0.0.tar.gz"
  expect_rc 0 "E3 pin strict" || return 1
  contains "$(cat "$mani")" '"crypto_policy": "strict"' || { fail "E3: manifest missing crypto_policy=strict"; return 1; }

  run_cli verify --config "$cfg" --manifest "$mani"
  expect_rc 0 "E3 recheck strict" || return 1
  expect_out_contains "VERIFIED (signed)" "E3 tier" || return 1
}

scenario_E4() {
  local cfg; cfg=$(new_cfg)
  local sdir="$WORK_DIR/runs/e4"
  mkdir -p "$sdir"
  cp "$BASE_ARTIFACT" "$sdir/app.tar.gz"
  local mani="$sdir/veripkg.json"

  run_cli pin --config "$cfg" --manifest "$mani" --hash "$BASE_HASH" app "$sdir/app.tar.gz"
  expect_rc 0 "E4 initial pin" || return 1

  printf 'evil-modification\n' > "$sdir/app.tar.gz"
  run_cli verify --config "$cfg" --manifest "$mani"
  expect_rc 2 "E4 tampered manifest recheck" || return 1
  expect_out_contains "UNVERIFIED" "E4 tier" || return 1
}

scenario_E5() {
  local cfg; cfg=$(new_cfg)
  local sdir="$WORK_DIR/runs/e5"
  mkdir -p "$sdir"

  cat > "$sdir/traversal.json" <<EOF
{
  "version": 1,
  "entries": [
    {
      "name": "escape",
      "file": "../secret.bin",
      "hash": "$BASE_HASH",
      "tier": "VERIFIED (pinned hash)"
    }
  ]
}
EOF
  run_cli verify --config "$cfg" --manifest "$sdir/traversal.json"
  expect_rc 1 "E5 ../ traversal" || return 1
  expect_err_contains "unsafe" "E5 ../ stderr" || return 1

  cat > "$sdir/abs.json" <<EOF
{
  "version": 1,
  "entries": [
    {
      "name": "abs",
      "file": "/etc/passwd",
      "hash": "$BASE_HASH",
      "tier": "VERIFIED (pinned hash)"
    }
  ]
}
EOF
  run_cli verify --config "$cfg" --manifest "$sdir/abs.json"
  expect_rc 1 "E5 absolute path" || return 1
  expect_err_contains "unsafe" "E5 abs stderr" || return 1
}

scenario_E6() {
  local cfg; cfg=$(new_cfg)
  local sdir="$WORK_DIR/runs/e6"
  mkdir -p "$sdir"

  run_cli verify --config "$cfg" --manifest "$sdir/missing.json"
  expect_rc 1 "E6 missing manifest" || return 1

  printf '{"version":1,"entries":[]}\n' > "$sdir/empty.json"
  run_cli verify --config "$cfg" --manifest "$sdir/empty.json"
  expect_rc 1 "E6 empty manifest" || return 1
}

# --- Group F ---

scenario_F1() {
  ensure_gpg_key rsa3072 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa3072"
  local fpr; fpr=$(cat "$kdir/fpr")
  local sdir="$WORK_DIR/runs/f1"
  mkdir -p "$sdir"
  cp "$BASE_ARTIFACT" "$sdir/app-1.0.0.tar.gz"
  local mani="$sdir/veripkg.json"

  # Quickstart order: positional arguments BEFORE flags on all subcommands.
  run_cli trust-key "$kdir/pub.asc" --expect-fingerprint "$fpr" --config "$cfg"
  expect_rc 0 "F1 trust-key interspersed" || return 1

  run_cli verify "$sdir/app-1.0.0.tar.gz" --min-tier signed --key "$fpr" --sums "$kdir/sums" --sig "$kdir/sums.asc" --config "$cfg"
  expect_rc 0 "F1 verify interspersed" || return 1

  run_cli pin my-app "$sdir/app-1.0.0.tar.gz" --manifest "$mani" --sums "$kdir/sums" --sig "$kdir/sums.asc" --config "$cfg"
  expect_rc 0 "F1 pin interspersed" || return 1

  run_cli keys --config "$cfg"
  expect_rc 0 "F1 keys" || return 1

  run_cli untrust-key "$fpr" --config "$cfg"
  expect_rc 0 "F1 untrust-key interspersed" || return 1
}

scenario_F2() {
  ensure_gpg_key rsa2048 || return 1
  local cfg; cfg=$(new_cfg)
  local kdir="$WORK_DIR/keys/rsa2048"
  local fpr; fpr=$(cat "$kdir/fpr")
  trust_fixture_key "$cfg" rsa2048 || return 1

  run_cli verify "$BASE_ARTIFACT" --json --min-tier signed --sums "$kdir/sums" --sig "$kdir/sums.asc" --config "$cfg"
  expect_rc 0 "F2 verify --json" || return 1

  if command -v python3 >/dev/null 2>&1; then
    if ! JSON_INPUT="$LAST_OUT" WANT_FPR="$fpr" python3 - <<'PY' 2>/dev/null
import json, os, sys
d = json.loads(os.environ["JSON_INPUT"])
required = ["tier", "ok", "file", "actual_hash", "expected_hash", "key_fingerprint", "signature_algorithm", "hash_algorithm", "crypto_advisory", "reason"]
missing = [k for k in required if not d.get(k)]
if missing or d["ok"] is not True or d["key_fingerprint"] != os.environ["WANT_FPR"] or d["signature_algorithm"] != "rsa-2048" or d["hash_algorithm"] != "sha256":
    sys.exit(1)
PY
    then
      fail "F2: JSON payload missing or invalid fields: $LAST_OUT"
      return 1
    fi
  else
    for field in '"tier": "VERIFIED (signed)"' '"ok": true' '"signature_algorithm": "rsa-2048"' '"hash_algorithm": "sha256"' '"crypto_advisory":' "\"key_fingerprint\": \"$fpr\""; do
      expect_out_contains "$field" "F2 json" || return 1
    done
  fi
}

scenario_F3() {
  local cfg; cfg=$(new_cfg)
  run_cli verify --config "$cfg" --hash "$BASE_HASH" "$BASE_ARTIFACT"
  expect_rc 0 "F3 verify" || return 1
  if printf '%s' "$LAST_OUT" | LC_ALL=C grep -q $'\033'; then
    fail "F3: NO_COLOR=1 output contained ANSI escape byte"
    return 1
  fi
}

scenario_F4() {
  local cfg; cfg=$(new_cfg)

  run_cli verify --config "$cfg" "$WORK_DIR/does-not-exist.tar.gz"
  expect_rc 1 "F4 missing file" || return 1

  run_cli verify --config "$cfg" --hash "$BASE_HASH" "https://example.invalid/app.tar.gz"
  expect_rc 1 "F4 remote artifact" || return 1

  run_cli verify --config "$cfg" --hash "$BASE_HASH" --key "1234ABCD" "$BASE_ARTIFACT"
  expect_rc 1 "F4 short --key" || return 1

  run_cli verify --config "$cfg" --min-tier magic --hash "$BASE_HASH" "$BASE_ARTIFACT"
  expect_rc 1 "F4 invalid --min-tier" || return 1

  run_cli verify --config "$cfg" --crypto-policy quantum --hash "$BASE_HASH" "$BASE_ARTIFACT"
  expect_rc 1 "F4 invalid --crypto-policy" || return 1

  run_cli bogus-subcommand
  expect_rc 1 "F4 unknown subcommand" || return 1

  run_cli verify --config "$cfg" "$BASE_ARTIFACT" "$BASE_ARTIFACT"
  expect_rc 1 "F4 too many args" || return 1

  run_cli verify --config "$cfg" --sums "http://example.invalid/SHA256SUMS" --sig "http://example.invalid/SHA256SUMS.asc" "$BASE_ARTIFACT"
  expect_rc 1 "F4 plain http without --allow-http" || return 1
}

# --- Group G ---

scenario_G1() {
  if [[ "$HAS_NODE" -eq 0 ]]; then
    return 2
  fi
  local log="$WORK_DIR/logs/worker.log"
  if ! (cd "$REPO_ROOT" && node --check cloudflare/worker.js && node --test cloudflare/worker.test.mjs) >"$log" 2>&1; then
    fail "G1 worker test failed: $(tail -n 10 "$log" | tr '\n' ' ')"
    return 1
  fi
}

scenario_G2() {
  local dir="$WORK_DIR/runs/g2"
  mkdir -p "$dir/site" "$dir/scripts"
  cp "$REPO_ROOT/site/index.html" "$dir/site/index.html"
  cp "$REPO_ROOT/scripts/stamp-site.sh" "$dir/scripts/stamp-site.sh"
  chmod +x "$dir/scripts/stamp-site.sh"

  # A valid version fills the placeholder in both the button and the snippet.
  if ! ( cd "$dir" && VERIPKG_VERSION=v1.2.3 ./scripts/stamp-site.sh >/dev/null 2>&1 ); then
    fail "G2 stamp with v1.2.3 failed"
    return 1
  fi
  local stamped
  stamped=$(grep -o 'data-veripkg-version="[^"]*"' "$dir/site/index.html" | head -1)
  if [[ "$stamped" != 'data-veripkg-version="v1.2.3"' ]]; then
    fail "G2 stamp did not apply: $stamped"
    return 1
  fi
  if ! grep -q '<span data-veripkg-version>' "$dir/site/index.html"; then
    fail "G2 placeholder span missing from index.html"
    return 1
  fi

  # Idempotent: a second run (the file is now modified) keeps the same version.
  if ! ( cd "$dir" && VERIPKG_VERSION=v1.2.3 ./scripts/stamp-site.sh >/dev/null 2>&1 ); then
    fail "G2 second stamp failed"
    return 1
  fi
  if [[ "$(grep -o 'data-veripkg-version="[^"]*"' "$dir/site/index.html" | head -1)" != 'data-veripkg-version="v1.2.3"' ]]; then
    fail "G2 stamp is not idempotent"
    return 1
  fi

  # No version clears the attribute so the page shows "latest", not a stale tag.
  if ! ( cd "$dir" && ./scripts/stamp-site.sh >/dev/null 2>&1 ); then
    fail "G2 clear-version run failed"
    return 1
  fi
  if grep -q 'data-veripkg-version=' "$dir/site/index.html"; then
    fail "G2 kept a stale version attribute with no tag"
    return 1
  fi

  # CI case: main is ahead of the last tag (no exact tag on HEAD, so the
  # fallback path and its dirty guard run), and the Cloudflare action's
  # `npm i wrangler` has left untracked package.json/node_modules behind.
  # Those must not count as a dirty tree, or every deploy silently skips the
  # stamp. This is the exact shape of the v0.5.0 deploy that shipped "latest".
  local npmdir="$WORK_DIR/runs/g2-npm"
  mkdir -p "$npmdir/site" "$npmdir/scripts"
  cp "$REPO_ROOT/site/index.html" "$npmdir/site/index.html"
  cp "$REPO_ROOT/scripts/stamp-site.sh" "$npmdir/scripts/stamp-site.sh"
  chmod +x "$npmdir/scripts/stamp-site.sh"
  (
    cd "$npmdir" || exit 1
    git init -q
    # A tracked file outside site/index.html, so the dirty case below has
    # something tracked to modify.
    printf 'notes\n' > NOTES.md
    git add -A
    git -c user.name=t -c user.email=t@t commit -qm base
    git tag v1.0.0
    # Move HEAD past the tag so the fallback path is taken.
    printf 'ahead\n' >> site/index.html
    git -c user.name=t -c user.email=t@t commit -qam ahead
    # npm pollution the action leaves behind, untracked.
    printf '{"private":true}\n' > package.json
    printf '{}\n' > package-lock.json
    mkdir -p node_modules/.bin && : > node_modules/.bin/wrangler
    ./scripts/stamp-site.sh >/dev/null 2>&1
  )
  if [[ "$(grep -o 'data-veripkg-version="[^"]*"' "$npmdir/site/index.html" | head -1)" != 'data-veripkg-version="v1.0.0"' ]]; then
    fail "G2 treated untracked npm artifacts as a dirty tree and skipped the stamp"
    return 1
  fi

  # Same setup, but a tracked file is modified: that must still block the
  # stamp, otherwise the guard no longer means anything.
  local dirtydir="$WORK_DIR/runs/g2-dirty"
  cp -a "$npmdir" "$dirtydir"
  (
    cd "$dirtydir" || exit 1
    git checkout -q site/index.html
    printf 'local edit\n' >> NOTES.md
    ./scripts/stamp-site.sh >/dev/null 2>&1
  )
  if grep -q 'data-veripkg-version=' "$dirtydir/site/index.html"; then
    fail "G2 stamped despite a tracked modification outside site/index.html"
    return 1
  fi

  # A commit ahead of the last tag (main after a merge) falls back to
  # the newest reachable tag instead of "latest".
  (
    cd "$dir" || exit 1
    git init -q
    git add -A
    git -c user.name=t -c user.email=t@t commit -qm base
    git tag v1.0.0
    echo change >> site/index.html
    git -c user.name=t -c user.email=t@t commit -qam ahead
    ./scripts/stamp-site.sh >/dev/null 2>&1
  )
  if [[ "$(grep -o 'data-veripkg-version="[^"]*"' "$dir/site/index.html" | head -1)" != 'data-veripkg-version="v1.0.0"' ]]; then
    fail "G2 did not fall back to the newest tag when HEAD is ahead of it"
    return 1
  fi

  # A non-semver version is refused rather than shipped.
  if ( cd "$dir" && VERIPKG_VERSION=not-a-version ./scripts/stamp-site.sh >/dev/null 2>&1 ); then
    fail "G2 accepted a non-semver version"
    return 1
  fi
}

# --- Group H ---

scenario_H1() {
  if ! command -v go >/dev/null 2>&1; then
    fail "H1: go toolchain not found"
    return 1
  fi
  local unformatted
  unformatted=$(cd "$REPO_ROOT" && gofmt -l .)
  if [[ -n "$unformatted" ]]; then
    fail "H1: gofmt unclean: ${unformatted//$'\n'/, }"
    return 1
  fi
  local vet_log="$WORK_DIR/logs/govet.log"
  if ! (cd "$REPO_ROOT" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go vet ./...) >"$vet_log" 2>&1; then
    fail "H1: go vet failed: $(cat "$vet_log" | tr '\n' ' ')"
    return 1
  fi
  local test_log="$WORK_DIR/logs/gotest.log"
  if ! (cd "$REPO_ROOT" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go test -race ./...) >"$test_log" 2>&1; then
    fail "H1: go test -race failed: $(tail -n 12 "$test_log" | tr '\n' ' ')"
    return 1
  fi
}

# Execution loop --------------------------------------------------------------

TOTAL=0
PASSED=0
FAILED=0
SKIPPED=0
JSON_ITEMS=""

if [[ "$JSON_MODE" -eq 0 ]]; then
  printf '%sveripkg scenario suite%s  %s(%s)%s\n\n' "$C_BOLD" "$C_RESET" "$C_DIM" "$VERIPKG_BIN" "$C_RESET"
fi

for i in "${!SCENARIO_IDS[@]}"; do
  id="${SCENARIO_IDS[$i]}"
  grp="${SCENARIO_GROUPS[$i]}"
  title="${SCENARIO_TITLES[$i]}"
  needs_gpg="${SCENARIO_NEEDS_GPG[$i]}"

  if ! should_run "$id" "$grp"; then
    continue
  fi

  TOTAL=$((TOTAL + 1))
  FAIL_REASON=""
  status=""
  detail=""

  if [[ "$needs_gpg" -eq 1 && "$HAS_GPG" -eq 0 ]]; then
    status="skip"
    detail="gpg unavailable or --no-gpg"
    SKIPPED=$((SKIPPED + 1))
  else
    "scenario_${id}"
    rc=$?
    if [[ "$rc" -eq 0 ]]; then
      status="pass"
      PASSED=$((PASSED + 1))
    elif [[ "$rc" -eq 2 ]]; then
      status="skip"
      detail="node unavailable"
      SKIPPED=$((SKIPPED + 1))
    else
      status="fail"
      detail="${FAIL_REASON:-assertion failed}"
      FAILED=$((FAILED + 1))
    fi
  fi

  if [[ "$JSON_MODE" -eq 0 ]]; then
    case "$status" in
      pass)
        printf '  %s✓%s %s%-4s%s [%s] %s\n' "$C_GREEN" "$C_RESET" "$C_BOLD" "$id" "$C_RESET" "$grp" "$title"
        ;;
      skip)
        printf '  %s-%s %s%-4s%s [%s] %s %s(%s)%s\n' "$C_YELLOW" "$C_RESET" "$C_BOLD" "$id" "$C_RESET" "$grp" "$title" "$C_DIM" "$detail" "$C_RESET"
        ;;
      fail)
        printf '  %s✗%s %s%-4s%s [%s] %s\n      %s%s%s\n' "$C_RED" "$C_RESET" "$C_BOLD" "$id" "$C_RESET" "$grp" "$title" "$C_RED" "$detail" "$C_RESET"
        ;;
    esac
  else
    esc_id=$(printf '%s' "$id" | json_escape)
    esc_grp=$(printf '%s' "$grp" | json_escape)
    esc_title=$(printf '%s' "$title" | json_escape)
    esc_detail=$(printf '%s' "$detail" | json_escape)
    item="{\"id\":\"$esc_id\",\"group\":\"$esc_grp\",\"title\":\"$esc_title\",\"status\":\"$status\",\"detail\":\"$esc_detail\"}"
    if [[ -z "$JSON_ITEMS" ]]; then
      JSON_ITEMS="$item"
    else
      JSON_ITEMS="$JSON_ITEMS,$item"
    fi
  fi
done

if [[ "$JSON_MODE" -eq 1 ]]; then
  esc_bin=$(printf '%s' "$VERIPKG_BIN" | json_escape)
  printf '{"binary":"%s","total":%d,"passed":%d,"failed":%d,"skipped":%d,"scenarios":[%s]}\n' \
    "$esc_bin" "$TOTAL" "$PASSED" "$FAILED" "$SKIPPED" "$JSON_ITEMS"
else
  printf '\n%sSummary:%s %s%d passed%s' "$C_BOLD" "$C_RESET" "$C_GREEN" "$PASSED" "$C_RESET"
  if [[ "$SKIPPED" -gt 0 ]]; then
    printf ', %s%d skipped%s' "$C_YELLOW" "$SKIPPED" "$C_RESET"
  fi
  if [[ "$FAILED" -gt 0 ]]; then
    printf ', %s%d failed%s' "$C_RED" "$FAILED" "$C_RESET"
  fi
  printf ' %s(total %d)%s\n' "$C_DIM" "$TOTAL" "$C_RESET"
fi

if [[ "$FAILED" -gt 0 ]]; then
  exit 1
fi
exit 0
