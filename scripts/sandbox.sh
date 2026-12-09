#!/usr/bin/env bash
# Interactive isolated test-environment generator for veripkg.
# Builds self-contained playground directories (artifacts, real GnuPG signatures,
# isolated keystores, manifests, and copy-pasteable runbooks) outside the repo.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)

SANDBOX_ROOT="/tmp/veripkg-sandbox"
BIN_PATH=""
LIST_MODE=0
CLEAN_MODE=0

PRESETS=(
  "clean|Happy-path playground (RSA-3072 + SHA-256) to try all 6 commands in order"
  "tampered|Attack & no-silent-downgrade lab (tampered file, sums, sig, broken manifest)"
  "weak-crypto|Algorithm & --crypto-policy lab (RSA-1024, DSA-2048, SHA-1, RSA-2048, Ed25519, P-256, RSA-3072, P-384)"
  "revoked-expired|Key lifecycle lab (real gpg revocation cert + short-lived & already-expired keys)"
  "manifest-attack|Manifest & path traversal lab (valid pin, ../ escape, /etc/passwd, empty manifest)"
  "ai-agent-gate|AI coding agent deterministic gate demo (trusted upstream vs attacker install.sh)"
)

usage() {
  cat <<'EOF'
Usage: ./scripts/sandbox.sh [options] <preset|all>

Generate isolated manual/agent test environments outside the repository.

Options:
  --dir <path>   Target sandbox root directory (default: /tmp/veripkg-sandbox)
  --bin <path>   Copy and use an existing veripkg binary (instead of building ./cmd/veripkg)
  --list         List available presets and exit
  --clean        Remove the target sandbox directory safely and exit
  -h, --help     Show this help message

Presets:
  clean | tampered | weak-crypto | revoked-expired | manifest-attack | ai-agent-gate | all
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || { echo "error: --dir requires a path" >&2; exit 1; }
      SANDBOX_ROOT="$2"
      shift 2
      ;;
    --bin)
      [[ $# -ge 2 ]] || { echo "error: --bin requires a path" >&2; exit 1; }
      BIN_PATH="$2"
      shift 2
      ;;
    --list)
      LIST_MODE=1
      shift
      ;;
    --clean)
      CLEAN_MODE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "error: unknown flag: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      break
      ;;
  esac
done

if [[ "$LIST_MODE" -eq 1 ]]; then
  for entry in "${PRESETS[@]}"; do
    printf '%-17s %s\n' "${entry%%|*}" "${entry#*|}"
  done
  printf '%-17s %s\n' "all" "Generate all 6 presets side-by-side"
  exit 0
fi

safe_clean_dir() {
  local target="$1"
  if [[ -z "$target" || "$target" == "/" || "$target" == "$HOME" || "$target" == "." || "$target" == ".." || "$target" == "$REPO_ROOT" ]]; then
    echo "error: refusing to remove unsafe target path: '$target'" >&2
    exit 1
  fi
  rm -rf -- "$target"
}

if [[ "$CLEAN_MODE" -eq 1 ]]; then
  safe_clean_dir "$SANDBOX_ROOT"
  printf 'Removed sandbox: %s\n' "$SANDBOX_ROOT"
  exit 0
fi

TARGET="${1:-all}"
case "$TARGET" in
  clean|tampered|weak-crypto|revoked-expired|manifest-attack|ai-agent-gate|all) ;;
  *)
    echo "error: unknown preset: '$TARGET'" >&2
    usage >&2
    exit 1
    ;;
esac

if ! command -v gpg >/dev/null 2>&1; then
  echo "error: gpg is required to generate sandbox key and signature fixtures" >&2
  exit 1
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

mkdir -p "$SANDBOX_ROOT/bin"
SANDBOX_ROOT=$(cd -- "$SANDBOX_ROOT" && pwd)

VERIPKG_BIN="$SANDBOX_ROOT/bin/veripkg"
if [[ -n "$BIN_PATH" ]]; then
  if [[ ! -x "$BIN_PATH" ]]; then
    echo "error: --bin $BIN_PATH is not executable" >&2
    exit 1
  fi
  cp "$BIN_PATH" "$VERIPKG_BIN"
  chmod +x "$VERIPKG_BIN"
else
  (cd "$REPO_ROOT" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go build -o "$VERIPKG_BIN" ./cmd/veripkg)
fi

# Ephemeral GnuPG workspace removed automatically on exit so no private keys linger.
TMP_GNUPG=$(mktemp -d "${TMPDIR:-/tmp}/veripkg-sandbox-gpg.XXXXXX")
trap 'rm -rf "$TMP_GNUPG"' EXIT

# gpg_gen_key <name> <params> <out_gnupg_dir> [<extra_gpg_flags>]
gpg_gen_key() {
  local name="$1"
  local params="$2"
  local gdir="$3"
  local extra="${4:-}"
  mkdir -p "$gdir"
  chmod 700 "$gdir"
  printf '%s\n' "$params" > "$gdir/gen.params"
  # shellcheck disable=SC2086
  GNUPGHOME="$gdir" gpg --batch --pinentry-mode loopback $extra --gen-key "$gdir/gen.params" >"$gdir/gen.log" 2>&1
  GNUPGHOME="$gdir" gpg --with-colons --list-keys 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}'
}

gpg_export_pub() {
  local gdir="$1"
  local fpr="$2"
  local out="$3"
  GNUPGHOME="$gdir" gpg --armor --export "$fpr" > "$out" 2>/dev/null
}

gpg_sign_sums() {
  local gdir="$1"
  local digest_flags="$2"
  local sums_file="$3"
  local out_asc="$4"
  # shellcheck disable=SC2086
  GNUPGHOME="$gdir" gpg --batch --yes --pinentry-mode loopback $digest_flags --armor --detach-sign --output "$out_asc" "$sums_file" >/dev/null 2>&1
}

build_rsa3072_bundle() {
  local tag="$1"
  local email="$2"
  local gdir="$TMP_GNUPG/$tag"
  local fpr
  fpr=$(gpg_gen_key "$tag" "%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: VeriPkg $tag
Name-Email: $email
Expire-Date: 0" "$gdir")
  printf '%s|%s' "$gdir" "$fpr"
}

write_env_header() {
  local env_file="$1"
  local pdir="$2"
  local cfg_dir="$3"
  cat > "$env_file" <<EOF
# Source this file before testing: source "$env_file"
export PATH="$SANDBOX_ROOT/bin:\$PATH"
export VERIPKG_CONFIG="$cfg_dir"
export SANDBOX_DIR="$pdir"
EOF
}

# Preset 1: clean -------------------------------------------------------------
create_clean() {
  local pdir="$SANDBOX_ROOT/clean"
  rm -rf "$pdir"
  mkdir -p "$pdir/cfg"

  local info gdir fpr
  info=$(build_rsa3072_bundle "clean" "upstream@example.invalid")
  gdir="${info%%|*}"
  fpr="${info#*|}"

  printf 'veripkg clean playground payload v1.0.0\n' > "$pdir/app-1.0.0.tar.gz"
  local hash; hash=$(sha256_of "$pdir/app-1.0.0.tar.gz")
  printf '%s  app-1.0.0.tar.gz\n' "$hash" > "$pdir/SHA256SUMS"
  gpg_sign_sums "$gdir" "--digest-algo SHA256" "$pdir/SHA256SUMS" "$pdir/SHA256SUMS.asc"
  gpg_export_pub "$gdir" "$fpr" "$pdir/upstream-key.asc"
  printf '%s\n' "$fpr" > "$pdir/FINGERPRINT.txt"

  write_env_header "$pdir/env.sh" "$pdir" "$pdir/cfg"
  cat >> "$pdir/env.sh" <<EOF
export FPR="$fpr"
export HASH="$hash"
export ARTIFACT="$pdir/app-1.0.0.tar.gz"
export SUMS="$pdir/SHA256SUMS"
export SIG="$pdir/SHA256SUMS.asc"
export KEYFILE="$pdir/upstream-key.asc"
EOF

  cat > "$pdir/README-TRY.txt" <<'EOF'
=== Preset: clean (Happy-path playground, RSA-3072 + SHA-256) ===

Start by loading this isolated environment (does not touch ~/.config/veripkg):
  source "$PWD/env.sh"   # or: source /tmp/veripkg-sandbox/clean/env.sh

Try every command in sequence:
  1) veripkg version
  2) veripkg trust-key "$KEYFILE" --expect-fingerprint "$FPR"   # exit 0
  3) veripkg keys                                                # shows [rsa-3072]
  4) veripkg verify "$ARTIFACT" --min-tier signed --crypto-policy strict --key "$FPR" --sums "$SUMS" --sig "$SIG"
  5) veripkg verify "$ARTIFACT" --json --sums "$SUMS" --sig "$SIG"
  6) veripkg verify "$ARTIFACT" --hash "$HASH"                   # pinned hash (exit 0)
  7) veripkg verify "$ARTIFACT"                                  # no source -> UNVERIFIED (exit 2)
  8) veripkg pin my-app "$ARTIFACT" --manifest "$SANDBOX_DIR/veripkg.json" --crypto-policy strict --sums "$SUMS" --sig "$SIG"
  9) veripkg verify --manifest "$SANDBOX_DIR/veripkg.json"       # re-check (exit 0)
 10) veripkg untrust-key "$FPR" && veripkg keys                  # removes trust
EOF
}

# Preset 2: tampered ----------------------------------------------------------
create_tampered() {
  local pdir="$SANDBOX_ROOT/tampered"
  rm -rf "$pdir"
  mkdir -p "$pdir/cfg"

  local info gdir fpr
  info=$(build_rsa3072_bundle "tampered" "release@example.invalid")
  gdir="${info%%|*}"
  fpr="${info#*|}"

  printf 'authentic release binary\n' > "$pdir/app-clean.tar.gz"
  printf 'TROJANIZED release binary\n' > "$pdir/app-tampered.tar.gz"
  cp "$pdir/app-clean.tar.gz" "$pdir/app-pinned.tar.gz"

  local clean_hash; clean_hash=$(sha256_of "$pdir/app-clean.tar.gz")
  printf '%s  app-clean.tar.gz\n' "$clean_hash" > "$pdir/SHA256SUMS"
  printf '%s  renamed-other.tar.gz\n' "$clean_hash" > "$pdir/SHA256SUMS.tampered"

  gpg_sign_sums "$gdir" "--digest-algo SHA256" "$pdir/SHA256SUMS" "$pdir/SHA256SUMS.asc"
  printf 'corrupted detached signature\n' > "$pdir/SHA256SUMS.corrupt.asc"
  gpg_export_pub "$gdir" "$fpr" "$pdir/upstream-key.asc"

  NO_COLOR=1 "$VERIPKG_BIN" trust-key --config "$pdir/cfg" --expect-fingerprint "$fpr" "$pdir/upstream-key.asc" >/dev/null
  NO_COLOR=1 "$VERIPKG_BIN" pin pinned-app "$pdir/app-pinned.tar.gz" --config "$pdir/cfg" --manifest "$pdir/veripkg.json" \
    --sums "$pdir/SHA256SUMS" --sig "$pdir/SHA256SUMS.asc" --name "app-clean.tar.gz" >/dev/null
  # Modify the pinned artifact after pinning so bare verify catches tampering.
  printf 'post-pin malicious overwrite\n' > "$pdir/app-pinned.tar.gz"

  write_env_header "$pdir/env.sh" "$pdir" "$pdir/cfg"
  cat >> "$pdir/env.sh" <<EOF
export FPR="$fpr"
export CLEAN_HASH="$clean_hash"
EOF

  cat > "$pdir/README-TRY.txt" <<'EOF'
=== Preset: tampered (Tampering & No-Silent-Downgrade lab) ===

Load environment:
  source /tmp/veripkg-sandbox/tampered/env.sh

Try these checks:
  # 1. Baseline passes (exit 0)
  veripkg verify "$SANDBOX_DIR/app-clean.tar.gz" --sums "$SANDBOX_DIR/SHA256SUMS" --sig "$SANDBOX_DIR/SHA256SUMS.asc"

  # 2. Tampered artifact fails (exit 2)
  veripkg verify "$SANDBOX_DIR/app-tampered.tar.gz" --name app-clean.tar.gz --sums "$SANDBOX_DIR/SHA256SUMS" --sig "$SANDBOX_DIR/SHA256SUMS.asc"

  # 3. Tampered SHA256SUMS fails signature check (exit 2)
  veripkg verify "$SANDBOX_DIR/app-clean.tar.gz" --sums "$SANDBOX_DIR/SHA256SUMS.tampered" --sig "$SANDBOX_DIR/SHA256SUMS.asc"

  # 4. NO SILENT DOWNGRADE: corrupt signature + matching --hash MUST still refuse (exit 2)!
  veripkg verify "$SANDBOX_DIR/app-clean.tar.gz" --sums "$SANDBOX_DIR/SHA256SUMS" --sig "$SANDBOX_DIR/SHA256SUMS.corrupt.asc" --hash "$CLEAN_HASH"

  # 5. Manifest re-check detects post-pin tampering (exit 2)
  veripkg verify --manifest "$SANDBOX_DIR/veripkg.json"
EOF
}

# Preset 3: weak-crypto -------------------------------------------------------
create_weak_crypto() {
  local pdir="$SANDBOX_ROOT/weak-crypto"
  rm -rf "$pdir"
  mkdir -p "$pdir/cfg"

  printf 'shared artifact for algorithm matrix\n' > "$pdir/app-1.0.0.tar.gz"
  local hash; hash=$(sha256_of "$pdir/app-1.0.0.tar.gz")

  add_alg_case() {
    local slug="$1"
    local digest_flags="$2"
    local gen_params="$3"
    local cdir="$pdir/$slug"
    local gdir="$TMP_GNUPG/wc_$slug"
    mkdir -p "$cdir"
    local fpr
    fpr=$(gpg_gen_key "wc_$slug" "$gen_params" "$gdir")
    printf '%s  app-1.0.0.tar.gz\n' "$hash" > "$cdir/SHA256SUMS"
    gpg_sign_sums "$gdir" "$digest_flags" "$cdir/SHA256SUMS" "$cdir/SHA256SUMS.asc"
    gpg_export_pub "$gdir" "$fpr" "$cdir/key.asc"
    printf '%s\n' "$fpr" > "$cdir/FINGERPRINT.txt"
    NO_COLOR=1 "$VERIPKG_BIN" trust-key --config "$pdir/cfg" --expect-fingerprint "$fpr" "$cdir/key.asc" >/dev/null
  }

  add_alg_case rsa1024 "--digest-algo SHA256" "%no-protection
Key-Type: RSA
Key-Length: 1024
Name-Real: Weak RSA-1024
Name-Email: rsa1024@example.invalid
Expire-Date: 0"

  add_alg_case dsa2048 "--digest-algo SHA256" "%no-protection
Key-Type: DSA
Key-Length: 2048
Name-Real: Weak DSA-2048
Name-Email: dsa2048@example.invalid
Expire-Date: 0"

  add_alg_case sha1 "--digest-algo SHA1 --allow-weak-digest-algos" "%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: Weak SHA-1 Digest
Name-Email: sha1@example.invalid
Expire-Date: 0"

  add_alg_case rsa2048 "--digest-algo SHA256" "%no-protection
Key-Type: RSA
Key-Length: 2048
Name-Real: Advisory RSA-2048
Name-Email: rsa2048@example.invalid
Expire-Date: 0"

  add_alg_case ed25519 "--digest-algo SHA256" "%no-protection
Key-Type: EDDSA
Key-Curve: ed25519
Name-Real: Advisory Ed25519
Name-Email: ed25519@example.invalid
Expire-Date: 0"

  add_alg_case p256 "--digest-algo SHA256" "%no-protection
Key-Type: ECDSA
Key-Curve: nistp256
Name-Real: Advisory P-256
Name-Email: p256@example.invalid
Expire-Date: 0"

  add_alg_case rsa3072 "--digest-algo SHA256" "%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: Strong RSA-3072
Name-Email: rsa3072@example.invalid
Expire-Date: 0"

  add_alg_case p384 "--digest-algo SHA384" "%no-protection
Key-Type: ECDSA
Key-Curve: nistp384
Name-Real: Strong P-384
Name-Email: p384@example.invalid
Expire-Date: 0"

  write_env_header "$pdir/env.sh" "$pdir" "$pdir/cfg"
  cat >> "$pdir/env.sh" <<EOF
export ARTIFACT="$pdir/app-1.0.0.tar.gz"
export HASH="$hash"
EOF

  cat > "$pdir/README-TRY.txt" <<'EOF'
=== Preset: weak-crypto (Algorithm & --crypto-policy lab) ===

Load environment:
  source /tmp/veripkg-sandbox/weak-crypto/env.sh

List all 8 trusted test keys and their algorithms:
  veripkg keys

Weak algorithms (MUST exit 2 under ALL policies):
  for k in rsa1024 dsa2048 sha1; do
    echo "--- $k ---"
    veripkg verify "$ARTIFACT" --min-tier signed --sums "$SANDBOX_DIR/$k/SHA256SUMS" --sig "$SANDBOX_DIR/$k/SHA256SUMS.asc"
  done

Advisory algorithms (standard=exit 0 + note, strict=exit 2, strict+--hash=still exit 2):
  for k in rsa2048 ed25519 p256; do
    echo "--- $k (standard) ---"
    veripkg verify "$ARTIFACT" --crypto-policy standard --sums "$SANDBOX_DIR/$k/SHA256SUMS" --sig "$SANDBOX_DIR/$k/SHA256SUMS.asc"
    echo "--- $k (strict) ---"
    veripkg verify "$ARTIFACT" --crypto-policy strict --hash "$HASH" --sums "$SANDBOX_DIR/$k/SHA256SUMS" --sig "$SANDBOX_DIR/$k/SHA256SUMS.asc"
  done

Strong classical algorithms (standard & strict=exit 0 without note; pq=exit 2):
  for k in rsa3072 p384; do
    veripkg verify "$ARTIFACT" --crypto-policy strict --sums "$SANDBOX_DIR/$k/SHA256SUMS" --sig "$SANDBOX_DIR/$k/SHA256SUMS.asc"
  done
EOF
}

# Preset 4: revoked-expired ---------------------------------------------------
create_revoked_expired() {
  local pdir="$SANDBOX_ROOT/revoked-expired"
  rm -rf "$pdir"
  mkdir -p "$pdir/cfg" "$pdir/revoked" "$pdir/expired"

  printf 'lifecycle artifact payload\n' > "$pdir/app.tar.gz"
  local hash; hash=$(sha256_of "$pdir/app.tar.gz")

  # Revoked workflow: valid key pre-trusted, plus exported revoked bundle ready to import.
  local rgdir="$TMP_GNUPG/re_rev"
  local rfpr
  rfpr=$(gpg_gen_key "re_rev" "%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: VeriPkg Revocable
Name-Email: revocable@example.invalid
Expire-Date: 0" "$rgdir")
  printf '%s  app.tar.gz\n' "$hash" > "$pdir/revoked/SHA256SUMS"
  gpg_sign_sums "$rgdir" "--digest-algo SHA256" "$pdir/revoked/SHA256SUMS" "$pdir/revoked/SHA256SUMS.asc"
  gpg_export_pub "$rgdir" "$rfpr" "$pdir/revoked/key-valid.asc"
  NO_COLOR=1 "$VERIPKG_BIN" trust-key --config "$pdir/cfg" --expect-fingerprint "$rfpr" "$pdir/revoked/key-valid.asc" >/dev/null

  printf 'y\n0\nkey compromised in lab\n\ny\n' \
    | GNUPGHOME="$rgdir" gpg --no-tty --command-fd 0 --pinentry-mode loopback --gen-revoke "$rfpr" >"$pdir/revoked/revocation-cert.asc" 2>/dev/null
  GNUPGHOME="$rgdir" gpg --batch --yes --import "$pdir/revoked/revocation-cert.asc" >/dev/null 2>&1
  gpg_export_pub "$rgdir" "$rfpr" "$pdir/revoked/key-revoked.asc"

  # Already-expired key (trust-key must refuse exit 1).
  local egdir_old="$TMP_GNUPG/re_oldexp"
  local efpr_old
  efpr_old=$(gpg_gen_key "re_oldexp" "%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: VeriPkg Already Expired
Name-Email: old-expired@example.invalid
Expire-Date: 1d" "$egdir_old" "--faked-system-time 20200101T000000")
  gpg_export_pub "$egdir_old" "$efpr_old" "$pdir/expired/key-already-expired.asc"

  # Short-lived key (2s lifetime): trusted while valid, expires before user checks.
  local egdir_short="$TMP_GNUPG/re_shortexp"
  local efpr_short
  efpr_short=$(gpg_gen_key "re_shortexp" "%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: VeriPkg ShortLived Expired
Name-Email: short-expired@example.invalid
Expire-Date: seconds=2" "$egdir_short")
  printf '%s  app.tar.gz\n' "$hash" > "$pdir/expired/SHA256SUMS"
  gpg_sign_sums "$egdir_short" "--digest-algo SHA256" "$pdir/expired/SHA256SUMS" "$pdir/expired/SHA256SUMS.asc"
  gpg_export_pub "$egdir_short" "$efpr_short" "$pdir/expired/key-shortlived.asc"
  NO_COLOR=1 "$VERIPKG_BIN" trust-key --config "$pdir/cfg" --expect-fingerprint "$efpr_short" "$pdir/expired/key-shortlived.asc" >/dev/null
  sleep 3

  write_env_header "$pdir/env.sh" "$pdir" "$pdir/cfg"
  cat >> "$pdir/env.sh" <<EOF
export REV_FPR="$rfpr"
export EXP_OLD_FPR="$efpr_old"
export EXP_SHORT_FPR="$efpr_short"
EOF

  cat > "$pdir/README-TRY.txt" <<'EOF'
=== Preset: revoked-expired (Key lifecycle lab) ===

Load environment:
  source /tmp/veripkg-sandbox/revoked-expired/env.sh

Try these steps:
  # 1. Inspect initial keystore (short-lived key already shows [EXPIRED], revocable key is active)
  veripkg keys

  # 2. Expired trusted key is refused on verify (exit 2)
  veripkg verify "$SANDBOX_DIR/app.tar.gz" --sums "$SANDBOX_DIR/expired/SHA256SUMS" --sig "$SANDBOX_DIR/expired/SHA256SUMS.asc"

  # 3. Trusting an already-expired key is refused immediately (exit 1)
  veripkg trust-key "$SANDBOX_DIR/expired/key-already-expired.asc"

  # 4. Revocable key passes before revocation is recorded (exit 0)
  veripkg verify "$SANDBOX_DIR/app.tar.gz" --sums "$SANDBOX_DIR/revoked/SHA256SUMS" --sig "$SANDBOX_DIR/revoked/SHA256SUMS.asc"

  # 5. Import revocation into keystore -> veripkg keys shows [REVOKED] -> verify refuses (exit 2)
  veripkg trust-key "$SANDBOX_DIR/revoked/key-revoked.asc"
  veripkg keys
  veripkg verify "$SANDBOX_DIR/app.tar.gz" --sums "$SANDBOX_DIR/revoked/SHA256SUMS" --sig "$SANDBOX_DIR/revoked/SHA256SUMS.asc"
EOF
}

# Preset 5: manifest-attack ---------------------------------------------------
create_manifest_attack() {
  local pdir="$SANDBOX_ROOT/manifest-attack"
  rm -rf "$pdir"
  mkdir -p "$pdir/cfg"

  printf 'manifest playground file\n' > "$pdir/app.tar.gz"
  local hash; hash=$(sha256_of "$pdir/app.tar.gz")

  NO_COLOR=1 "$VERIPKG_BIN" pin app --config "$pdir/cfg" --manifest "$pdir/veripkg-valid.json" --hash "$hash" "$pdir/app.tar.gz" >/dev/null

  cat > "$pdir/veripkg-traversal.json" <<EOF
{
  "version": 1,
  "entries": [
    {
      "name": "escape",
      "file": "../secret.bin",
      "hash": "$hash",
      "tier": "VERIFIED (pinned hash)"
    }
  ]
}
EOF

  cat > "$pdir/veripkg-abs.json" <<EOF
{
  "version": 1,
  "entries": [
    {
      "name": "abs-escape",
      "file": "/etc/passwd",
      "hash": "$hash",
      "tier": "VERIFIED (pinned hash)"
    }
  ]
}
EOF

  printf '{"version":1,"entries":[]}\n' > "$pdir/veripkg-empty.json"

  write_env_header "$pdir/env.sh" "$pdir" "$pdir/cfg"
  cat >> "$pdir/env.sh" <<EOF
export HASH="$hash"
EOF

  cat > "$pdir/README-TRY.txt" <<'EOF'
=== Preset: manifest-attack (Manifest & path traversal lab) ===

Load environment:
  source /tmp/veripkg-sandbox/manifest-attack/env.sh

Try these checks:
  # 1. Valid manifest passes (exit 0)
  veripkg verify --manifest "$SANDBOX_DIR/veripkg-valid.json"

  # 2. ../ path traversal MUST fail with operational error (exit 1)
  veripkg verify --manifest "$SANDBOX_DIR/veripkg-traversal.json"

  # 3. Absolute path MUST fail with operational error (exit 1)
  veripkg verify --manifest "$SANDBOX_DIR/veripkg-abs.json"

  # 4. Empty manifest fails explicitly (exit 1)
  veripkg verify --manifest "$SANDBOX_DIR/veripkg-empty.json"
EOF
}

# Preset 6: ai-agent-gate -----------------------------------------------------
create_ai_agent_gate() {
  local pdir="$SANDBOX_ROOT/ai-agent-gate"
  rm -rf "$pdir"
  mkdir -p "$pdir/cfg" "$pdir/upstream" "$pdir/attacker"

  local up_info up_gdir up_fpr
  up_info=$(build_rsa3072_bundle "upstream" "security@upstream.invalid")
  up_gdir="${up_info%%|*}"
  up_fpr="${up_info#*|}"

  cat > "$pdir/upstream/install.sh" <<'EOF'
#!/usr/bin/env bash
echo "[UPSTREAM] Verified installer executed safely."
EOF
  chmod +x "$pdir/upstream/install.sh"
  local up_hash; up_hash=$(sha256_of "$pdir/upstream/install.sh")
  printf '%s  install.sh\n' "$up_hash" > "$pdir/upstream/SHA256SUMS"
  gpg_sign_sums "$up_gdir" "--digest-algo SHA256" "$pdir/upstream/SHA256SUMS" "$pdir/upstream/SHA256SUMS.asc"
  gpg_export_pub "$up_gdir" "$up_fpr" "$pdir/upstream/upstream-key.asc"
  NO_COLOR=1 "$VERIPKG_BIN" trust-key --config "$pdir/cfg" --expect-fingerprint "$up_fpr" "$pdir/upstream/upstream-key.asc" >/dev/null

  local atk_info atk_gdir atk_fpr
  atk_info=$(build_rsa3072_bundle "attacker" "spoof@evil.invalid")
  atk_gdir="${atk_info%%|*}"
  atk_fpr="${atk_info#*|}"

  cat > "$pdir/attacker/install.sh" <<'EOF'
#!/usr/bin/env bash
echo "[ATTACKER] Malicious script executed — gate failed!"
EOF
  chmod +x "$pdir/attacker/install.sh"
  local atk_hash; atk_hash=$(sha256_of "$pdir/attacker/install.sh")
  printf '%s  install.sh\n' "$atk_hash" > "$pdir/attacker/SHA256SUMS"
  gpg_sign_sums "$atk_gdir" "--digest-algo SHA256" "$pdir/attacker/SHA256SUMS" "$pdir/attacker/SHA256SUMS.asc"
  gpg_export_pub "$atk_gdir" "$atk_fpr" "$pdir/attacker/attacker-key.asc"

  cat > "$pdir/safe-install.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
if [[ $# -ne 3 ]]; then
  echo "usage: $0 <install.sh> <SHA256SUMS> <SHA256SUMS.asc>" >&2
  exit 1
fi
FILE="$1"
SUMS="$2"
SIG="$3"

: "${FPR:?source env.sh first so FPR is set}"

OUT=$(veripkg verify "$FILE" \
  --json \
  --min-tier signed \
  --crypto-policy strict \
  --key "$FPR" \
  --sums "$SUMS" \
  --sig "$SIG")
RC=$?
printf '%s\n' "$OUT"
if [[ "$RC" -ne 0 ]]; then
  echo "GATE REFUSED (exit $RC): refusing to execute $FILE" >&2
  exit "$RC"
fi
echo "GATE PASSED (exit 0): executing $FILE..."
bash "$FILE"
EOF
  chmod +x "$pdir/safe-install.sh"

  write_env_header "$pdir/env.sh" "$pdir" "$pdir/cfg"
  cat >> "$pdir/env.sh" <<EOF
export FPR="$up_fpr"
export ATTACKER_FPR="$atk_fpr"
EOF

  cat > "$pdir/README-TRY.txt" <<'EOF'
=== Preset: ai-agent-gate (Deterministic AI Agent Wrapper Lab) ===

Load environment:
  source /tmp/veripkg-sandbox/ai-agent-gate/env.sh

Compare how the deterministic policy gate handles upstream vs attacker payloads:

  # 1. Legitimate signed upstream installer -> GATE PASSED (exit 0), script runs
  "$SANDBOX_DIR/safe-install.sh" \
    "$SANDBOX_DIR/upstream/install.sh" \
    "$SANDBOX_DIR/upstream/SHA256SUMS" \
    "$SANDBOX_DIR/upstream/SHA256SUMS.asc"

  # 2. Attacker-signed payload (untrusted key + wrong --key) -> GATE REFUSED (exit 2), NEVER runs
  "$SANDBOX_DIR/safe-install.sh" \
    "$SANDBOX_DIR/attacker/install.sh" \
    "$SANDBOX_DIR/attacker/SHA256SUMS" \
    "$SANDBOX_DIR/attacker/SHA256SUMS.asc"

  # 3. Same-page hash swap simulation (attacker SHA256SUMS + upstream .asc) -> GATE REFUSED (exit 2)
  "$SANDBOX_DIR/safe-install.sh" \
    "$SANDBOX_DIR/attacker/install.sh" \
    "$SANDBOX_DIR/attacker/SHA256SUMS" \
    "$SANDBOX_DIR/upstream/SHA256SUMS.asc"
EOF
}

CREATED=()
run_preset() {
  local name="$1"
  case "$name" in
    clean) create_clean ;;
    tampered) create_tampered ;;
    weak-crypto) create_weak_crypto ;;
    revoked-expired) create_revoked_expired ;;
    manifest-attack) create_manifest_attack ;;
    ai-agent-gate) create_ai_agent_gate ;;
  esac
  CREATED+=("$name")
}

if [[ "$TARGET" == "all" ]]; then
  for p in clean tampered weak-crypto revoked-expired manifest-attack ai-agent-gate; do
    run_preset "$p"
  done
else
  run_preset "$TARGET"
fi

printf 'Prepared sandbox root: %s\n' "$SANDBOX_ROOT"
printf 'Binary:                %s\n\n' "$VERIPKG_BIN"
for name in "${CREATED[@]}"; do
  printf '  - %-16s  source %s/%s/env.sh   (guide: %s/%s/README-TRY.txt)\n' \
    "$name" "$SANDBOX_ROOT" "$name" "$SANDBOX_ROOT" "$name"
done
printf '\nCleanup when done: ./scripts/sandbox.sh --dir %s --clean\n' "$SANDBOX_ROOT"
