# Test Scenarios & Verification Runbook

`veripkg` ships a self-contained scenario runner ([`scripts/test-scenarios.sh`](../scripts/test-scenarios.sh)) designed for **both human operators** (interactive terminal output, no AI required) and **AI coding agents** (machine-readable `--json` report, deterministic exit codes, zero side effects on `~/.gnupg` or `~/.config/veripkg`).

Every run builds or targets a single binary inside an ephemeral temp directory (`mktemp -d`, deleted automatically on exit) with isolated keystores, manifests, and per-key GnuPG homedirs.

## Quick Commands

```bash
# Full suite (CLI, tampering, real GnuPG matrix, lifecycle, manifest, Worker, Go race tests)
./scripts/test-scenarios.sh

# Strict mode (fail instead of skipping if gpg or node is missing)
./scripts/test-scenarios.sh --require-gpg --require-node

# List every scenario ID, group, and title
./scripts/test-scenarios.sh --list

# Black-box only (Groups A-F: fast CLI + GnuPG check, skips Worker and Go tests)
./scripts/test-scenarios.sh --blackbox-only --require-gpg

# Single group or specific scenarios
./scripts/test-scenarios.sh --group C
./scripts/test-scenarios.sh --only A1,C3,D6,D7

# Machine-readable JSON report for AI agents and CI tooling
./scripts/test-scenarios.sh --blackbox-only --require-gpg --json
```

<details>
<summary>Verifying and testing a published release binary</summary>

Download an official release binary alongside `SHA256SUMS`, verify its checksum and SLSA build provenance, and run the full black-box matrix directly against that binary (`--bin`):

```bash
V=v0.6.0
gh release download "$V" --repo Taresu/veripkg \
  --pattern 'veripkg_*_linux_amd64' --pattern SHA256SUMS --pattern 'SHA256SUMS.asc' --pattern 'RELEASE_KEY.asc'
grep 'linux_amd64' SHA256SUMS | sha256sum -c -
gh attestation verify veripkg_${V}_linux_amd64 --repo Taresu/veripkg   # requires gh >= 2.49

# When the release carries SHA256SUMS.asc, verify it with veripkg itself:
veripkg trust-key --expect-fingerprint <RELEASE_KEY_FPR> RELEASE_KEY.asc
veripkg verify --min-tier signed --key <RELEASE_KEY_FPR> \
  --sums SHA256SUMS --sig SHA256SUMS.asc veripkg_${V}_linux_amd64

chmod +x veripkg_${V}_linux_amd64
./scripts/test-scenarios.sh --bin ./veripkg_${V}_linux_amd64 --blackbox-only --require-gpg
```

</details>

---

## Interactive Test Sandboxes (Manual & Agent Playgrounds)

If you want a **persistent, isolated playground** where you or an AI agent can run commands manually against realistic fixtures (without modifying `~/.gnupg`, `~/.config/veripkg`, or the repository), generate one or all 6 presets with [`scripts/sandbox.sh`](../scripts/sandbox.sh):

```bash
# List available presets
./scripts/sandbox.sh --list

# Generate all 6 scenarios under /tmp/veripkg-sandbox (or choose one preset)
./scripts/sandbox.sh all
./scripts/sandbox.sh weak-crypto

# Load a preset into your shell (sets PATH and VERIPKG_CONFIG) and read its guide
source /tmp/veripkg-sandbox/clean/env.sh
cat /tmp/veripkg-sandbox/clean/README-TRY.txt

# Remove the sandbox directory when finished
./scripts/sandbox.sh --clean
```

| Preset | Purpose | Key Fixtures Included |
|---|---|---|
| `clean` | Practice all 6 CLI commands end-to-end | RSA-3072 key, `SHA256SUMS` + `.asc`, empty `cfg/` |
| `tampered` | Verify attack detection & no-silent-downgrade | Clean vs trojanized tarballs, tampered `SHA256SUMS`, corrupt `.asc`, broken pinned manifest |
| `weak-crypto` | Compare `--crypto-policy standard\|strict\|pq` | 8 real GnuPG keys (`rsa1024`, `dsa2048`, `sha1`, `rsa2048`, `ed25519`, `p256`, `rsa3072`, `p384`) |
| `revoked-expired` | Test `[REVOKED]` and `[EXPIRED]` lifecycle | Active + revocable key, revocation cert, short-lived expired key, already-expired key |
| `manifest-attack` | Inspect manifest safety & traversal defenses | Valid manifest, `../` escape, `/etc/passwd`, empty manifest |
| `ai-agent-gate` | Test deterministic AI agent execution gating | `safe-install.sh` wrapper + trusted upstream vs untrusted attacker `install.sh` |

---

## Scenario Catalog (44 Scenarios)

### Group A: Trust Tiers & Core Invariant

| ID | What is tested | Security Invariant / Threat | Exit | Reqs |
|---|---|---|---|---|
| `A1` | `VERIFIED (signed)` happy path (RSA-3072 + SHA-256) | Signed sums match artifact and report `rsa-3072 / sha256` | `0` | `gpg` |
| `A2` | `VERIFIED (pinned hash)` happy path (`--hash`) | Explicit pinned digest matches local artifact | `0` | none |
| `A3` | Refusal with no trusted source (`verify <file>`) | Rejects unanchored verification attempts | `2` | none |
| `A4` | `--min-tier signed` with `--hash` only | Enforces cryptographic signature policy over hash pins | `2` | none |
| `A5` | `--min-tier signed` with valid signed sums | Accepts explicit independent OpenPGP anchor | `0` | `gpg` |
| `A6` | `--sums` without `--sig` | Rejects unsigned checksum lists | `2` | none |
| `A7` | Custom `--name` lookup in `SHA256SUMS` | Matches renamed downloads; refuses missing entry aliases | `0` / `2` | `gpg` |

### Group B: Tampering, Downgrade & Attack Resistance

| ID | What is tested | Security Invariant / Threat | Exit | Reqs |
|---|---|---|---|---|
| `B1` | Modified artifact bytes vs valid signed sums | Detects trojanized/corrupted download binary | `2` | `gpg` |
| `B2` | Modified `SHA256SUMS` after signing | Prevents post-signature checksum substitution | `2` | `gpg` |
| `B3` | Corrupted detached signature `.asc` | Rejects malformed or truncated signatures | `2` | `gpg` |
| `B4` | Broken `--sig` + matching `--hash` on CLI | **No silent downgrade** from signed failure to hash pin | `2` | `gpg` |
| `B5` | Signed `veripkg.json` entry whose `.asc` later breaks | **No silent downgrade** during manifest re-check | `2` | `gpg` |
| `B6` | Valid signed sums + mismatched `--hash` | Rejects conflicting trust inputs | `2` | `gpg` |
| `B7` | Wrong pinned `--hash` | Detects hash mismatch | `2` | none |
| `B8` | Valid signature by an untrusted key | Rejects Trust-On-First-Use (TOFU) | `2` | `gpg` |
| `B9` | Signed by trusted key A while `--key` requires B | Prevents trusted-key substitution | `2` | `gpg` |

### Group C: Cryptographic Algorithms & `--crypto-policy` (Real GnuPG)

| ID | What is tested | Security Invariant / Threat | Exit | Reqs |
|---|---|---|---|---|
| `C1` | RSA-1024 + SHA-256 under `standard`, `strict`, `pq` | Rejects legacy `< 2047`-bit RSA unconditionally | `2` | `gpg` |
| `C2` | DSA-2048 + SHA-256 under `standard`, `strict`, `pq` | Rejects DSA keys unconditionally | `2` | `gpg` |
| `C3` | RSA-3072 signed with `SHA-1` (`--allow-weak-digest-algos`) | Rejects SHA-1 digest signatures unconditionally | `2` | `gpg` |
| `C4` | RSA-2048 + SHA-256 (`standard` / `strict` / `pq`) | `standard` passes with `note`; `strict`/`pq` refuse without `--hash` fallback | `0` / `2` | `gpg` |
| `C5` | Ed25519 + SHA-256 (`standard` / `strict` / `pq`) | `standard` passes with `note`; `strict`/`pq` refuse | `0` / `2` | `gpg` |
| `C6` | ECDSA P-256 + SHA-256 (`standard` / `strict` / `pq`) | `standard` passes with `note`; `strict`/`pq` refuse | `0` / `2` | `gpg` |
| `C7` | RSA-3072 + SHA-256 (`standard` / `strict` / `pq`) | Passes `standard` and `strict` cleanly; refused by `pq` | `0` / `2` | `gpg` |
| `C8` | ECDSA P-384 + SHA-384 (`standard` / `strict` / `pq`) | Passes `standard` and `strict` cleanly; refused by `pq` | `0` / `2` | `gpg` |

### Group D: Key Lifecycle & Keystore Safety

| ID | What is tested | Security Invariant / Threat | Exit | Reqs |
|---|---|---|---|---|
| `D1` | `trust-key --expect-fingerprint` + `keys` | Enforces exact fingerprint and displays `[alg]` | `0` | `gpg` |
| `D2` | `trust-key --expect-fingerprint <wrong>` | Fails (`exit 1`) and leaves keystore untouched | `1` | `gpg` |
| `D3` | Remote HTTPS `trust-key` without `--expect-fingerprint` | Blocks blind network key injection | `1` | none |
| `D4` | Multi-key bundle without/with `--allow-multi` | Prevents stealth extra keys in keyrings | `1` / `0` | `gpg` |
| `D5` | `untrust-key` short ID refusal + full fingerprint removal | Rejects ambiguous 8-char IDs; revokes future trust | `1` / `0` / `2` | `gpg` |
| `D6` | Real `gpg --gen-revoke` certificate import + `keys` + `verify` | Refuses brand-new revoked keys; records revocations and blocks use | `1` / `0` / `2` | `gpg` |
| `D7` | Expired key rejection + expiry after trusting | Refuses trusting expired keys; flags `[EXPIRED]` and refuses verify | `1` / `0` / `2` | `gpg` |

### Group E: Manifest Workflow & Path Safety

| ID | What is tested | Security Invariant / Threat | Exit | Reqs |
|---|---|---|---|---|
| `E1` | `pin` with mismatched hash | Never writes untrusted entries to `veripkg.json` | `2` | none |
| `E2` | `pin --hash` + bare `verify --manifest` | Idempotent re-verification of pinned manifests | `0` | none |
| `E3` | `pin --crypto-policy strict` persistence | Stores and enforces strict policy on later `verify` | `0` | `gpg` |
| `E4` | Manifest re-check after artifact tampering | Detects post-pin modification | `2` | none |
| `E5` | Manifest `../` traversal and `/etc/passwd` absolute path | Blocks arbitrary filesystem read outside manifest dir | `1` | none |
| `E6` | Bare `verify` on missing or empty manifest | Fails explicitly with operational error | `1` | none |

### Group F: CLI Contract, Output Modes & Operational Errors

| ID | What is tested | Security Invariant / Threat | Exit | Reqs |
|---|---|---|---|---|
| `F1` | Interspersed flags (positional args before flags) | Ensures Quickstart commands never fail flag parsing | `0` | `gpg` |
| `F2` | `--json` structured schema check | Validates `tier`, `ok`, hashes, key, algorithms, advisory | `0` | `gpg` |
| `F3` | `NO_COLOR=1` output cleanliness | Emits zero ANSI escape sequences | `0` | none |
| `F4` | Operational error exit codes (`exit 1`) | Missing file, remote artifact, short `--key`, bad flags, `http://` without `--allow-http` | `1` | none |

### Group G & Group H: Worker Security & Pure-Go Test Suite

| ID | What is tested | Coverage Notes | Exit | Reqs |
|---|---|---|---|---|
| `G1` | `node --check cloudflare/worker.js` + `node --test cloudflare/worker.test.mjs` | CSP and HSTS headers, `/veripkg` redirects, traversal & dotfile blocking, fail-closed `503`/`500` | `0` | `node` |
| `G2` | `scripts/stamp-site.sh` on a copied `site/index.html` | Fills the `data-veripkg-version` placeholder from `VERIPKG_VERSION` and refuses a non-semver tag | `0` | none |
| `H1` | `gofmt -l .`, `go vet ./...`, `go test -race ./...` | Unit/integration tests including **RFC 9580 v6 PQC** (`ML-DSA-65+Ed25519`, `SLH-DSA`), subkey mismatch, `secp256k1`, ElGamal, and fetcher limits | `0` | `go` |

> **Why PQC, subkeys, `secp256k1`, and ElGamal run in `H1`:** GnuPG 2.4 does not generate RFC 9580 v6 `ML-DSA`/`SLH-DSA` keys or legacy ElGamal signatures cleanly in batch mode, so `H1` exercises those paths directly in `internal/pgp` and `cmd/veripkg` using `ProtonMail/go-crypto/openpgp/v2`.

## Site render check

`./scripts/test-site-render.sh` stamps a temporary copy of `site/`, loads it in
headless Chrome, and fails if page content is missing or a version placeholder
is not filled. It runs in CI and before every site deploy. Set `CHROME_BIN` if
Chrome or Chromium is not on `PATH`.
