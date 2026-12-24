# Security Model, Architecture & Trust Anchors

This document explains how `veripkg` enforces its core security invariant, how
its internal modules separate trust decisions from I/O, and where its threat
boundaries lie.

---

## 1. Core Invariant & Trust Tiers

**Never emit a `VERIFIED` result unless the expected value came from a source
independent of the download.**

A SHA-256 hash copied from the same download page protects against random
transport corruption, not against an attacker who controls that page or mirror.
`veripkg` refuses to print a generic checkmark and always prints the exact tier
proven:

| Tier | Meaning | Exit Code | Protects Against |
|---|---|---|---|
| `VERIFIED (signed)` | File's SHA-256 matched a `SHA256SUMS` whose OpenPGP detached signature verified against an explicitly trusted key. | `0` | Corruption **and** tampering (authenticity + integrity). |
| `VERIFIED (pinned hash)` | File matched a 64-hex SHA-256 digest recorded earlier. | `0` | Corruption; tampering **only** if the pinned hash came from an independent source. |
| `UNVERIFIED` | No independent anchor, invalid/missing signature, revoked/expired key, or `--min-tier` violation. | `2` | Refusal; `veripkg` never pretends otherwise. |

Operational failures (missing local file, bad CLI flags, malformed `SHA256SUMS`,
network timeout, invalid fingerprint format) return exit code `1`.

### No-Silent-Downgrade Guarantee

- If signed verification (`--sums` + `--sig`) is attempted and **fails** (for
  example: bad signature, revoked/expired key, key mismatch via `--key`, or
  filename missing from `SHA256SUMS`), `veripkg` **immediately refuses with
  exit code `2`**. It never silently falls back to `--hash` or a hash stored in
  `veripkg.json`.
- When both `--sums`/`--sig` and `--hash` are provided, **both** checks must
  succeed.
- A lone `--sums` without `--sig` is not an anchor. Alone it refuses with a
  reason naming the missing `--sig`; with `--hash` it verifies on the pin and
  reports a warning (`warn` row, `warning` in `--json`) that only `--hash` was
  used, so the sums file is never mistaken for a check that ran.
- `--min-tier signed` refuses any `VERIFIED (pinned hash)` outcome (exit `2`).
- `--crypto-policy strict` and `pq` imply `--min-tier signed`: a pinned hash
  alone is refused (exit `2`, reason `crypto policy … requires a signed
  result`) unless `--min-tier pinned` is passed explicitly. This applies to
  `verify`, `pin`, and manifest re-checks run with these flags.
- During `veripkg verify` against a manifest (`veripkg.json`), each entry enforces
  at least the tier recorded when it was pinned (`entry.Tier`) or the CLI
  `--min-tier`, whichever is stricter.

---

## 2. Architecture: Pure Decision Core vs. I/O

```
  CLI / Manifest (cmd/veripkg)
        │
        ├──▶ fetcher   (local, file://, https://; size cap + timeout + no downgrade)
        ├──▶ hasher    (streaming SHA-256 over local artifact)
        ├──▶ sumsfile  (strict SHA256SUMS parser; rejects duplicates/malformed lines)
        ├──▶ pgp       (pure-Go OpenPGP via ProtonMail/go-crypto openpgp/v2; no system gpg)
        ├──▶ keystore  (~/.config/veripkg/keys; 0700 dir, 0600 atomic writes)
        └──▶ manifest  (veripkg.json via stdlib encoding/json; atomic saves)
                │
                ▼
         internal/verify   ◀── Pure, zero-I/O decision logic (constant-time compare)
```

Separating `internal/verify` from all network and filesystem I/O ensures every
code path that can produce a `VERIFIED` tier is deterministic and unit-tested
in isolation.

---

## 3. The Three Distinct Trust Anchors (Why Not `dpkg-sig`?)

In Debian/APT ecosystems, three differently-keyed mechanisms exist:

1. **Repository signature (`InRelease` / `Release.gpg`, repo key)**: verified
   automatically by `apt`/`dnf` on every package install, transitively covering
   every package hash in the repo index. `veripkg` does **not** duplicate this.
2. **Inline package signature (`dpkg-sig --verify`, package key)**: legacy
   mechanism embedded inside `.deb` files, often signed by a completely
   different key than the repository. `veripkg` does **not** use this.
3. **Detached signature over checksums (`SHA256SUMS` + `.asc`/`.sig`)**:
   what `veripkg`'s `VERIFIED (signed)` tier verifies.

### Concrete Case: ProtonVPN Bootstrap `.deb`

ProtonVPN's Linux documentation explicitly warns users not to run
`dpkg-sig --verify` against the bootstrap `.deb` because its release process
uses separate keys for the bootstrap package and the apt repository. Since
ProtonVPN publishes only a bare SHA-256 hash for that bootstrap `.deb` (and no
signed `SHA256SUMS`), `VERIFIED (pinned hash)` is the appropriate option,
ideally sourcing the hash independently of the download page. Once installed,
`apt` verifies all subsequent updates via the repository signature (#1).

---

## 4. Keystore, Transport & Manifest Hardening

- **Full fingerprints only**: `--key`, `untrust-key`, and `--expect-fingerprint`
  require a full 40-character (OpenPGP v4) or 64-character (OpenPGP v6) hex
  fingerprint. Short 8-char or 16-char key IDs are rejected because they are
  vulnerable to collision attacks.
- **`--key` matches the primary key**: the expected value is the signer's
  primary-key fingerprint, even when a signing subkey actually made the
  signature (`veripkg keys` prints each subkey's own fingerprint too, but
  `--key` and `--expect-fingerprint` take the primary).
- **Explicit key trust & scoping**:
  - `veripkg trust-key <https-url>` refuses remote URLs unless
    `--expect-fingerprint <fpr>` is provided.
  - Multi-key bundles are rejected unless `--expect-fingerprint` or
    `--allow-multi` is explicitly passed.
  - **Flat keystore caveat**: The keystore holds all trusted keys globally. If
    you trust keys from multiple vendors, always pass `--key <40-hex-fpr>` (or
    pin with `--key`) so key A cannot sign artifacts for project B.
- **Revocation & expiration handling**:
  - `internal/pgp` preserves `ErrKeyRevoked`, `ErrKeyExpired`,
    `ErrSignatureExpired`, `WeakAlgorithmError`, and `ErrUnknownIssuer` instead
    of masking them.
  - `trust-key` rejects new expired or revoked keys. If a key is **already** in
    the keystore and you import an updated certificate containing its revocation,
    `veripkg` records the revocation in the store so future verifications fail
    with a clear revocation notice.
  - Keys can be removed anytime via `veripkg untrust-key <fingerprint>`.
- **Transport defaults**:
  - Remote fetches require `https://` with TLS >= 1.2 by default.
  - Plain `http://` is refused unless `--allow-http` is explicitly passed on
    `verify`/`pin` (never allowed on `trust-key`).
  - `https://` → `http://` downgrade redirects are always blocked, even with
    `--allow-http`.
  - Both HTTP responses and control files are size-capped (`32 MiB`) via
    `io.LimitReader` on the open descriptor.
- **Manifest integrity (`veripkg.json`)**:
  - `veripkg verify` (manifest mode) rejects absolute paths and `../` path
    traversal in `file` entries.
  - `veripkg pin --crypto-policy <policy>` records `crypto_policy` in
    `veripkg.json`, and `veripkg verify` enforces the stricter of the CLI
    policy and the manifest entry policy.
  - Treat `veripkg.json` as security configuration: review diffs in PRs and
    never blindly re-check an untrusted `veripkg.json` from an unvetted fork.

### Cryptographic Algorithm Visibility, Policies & Post-Quantum OpenPGP

`internal/pgp` verifies detached signatures via `ProtonMail/go-crypto` `openpgp/v2`,
enforcing baseline rejections (RSA < 2048 bits, DSA, ElGamal, `secp256k1`, and
MD5/SHA-1/RIPEMD-160 digests) as well as current-time (`now`) primary key and
subkey revocation/expiration checks.

Every signed verification result surfaces the exact signing key algorithm,
primary key algorithm (if different, such as a signing subkey), and digest hash
(`alg` row in terminal output; `signature_algorithm`, `primary_algorithm`,
`hash_algorithm`, and `post_quantum` in `--json`), plus `--crypto-policy`:

| Policy | Accepted Signing & Primary Keys | Approved Hashes | Behavior on Weaker Classical Keys |
|---|---|---|---|
| `standard` *(default)* | RSA ≥ 2048, ECDSA P-256+, Ed25519, Ed448, RFC 9580 v6 PQC | SHA-256+, SHA-3 | Passes with a non-blocking `note` advisory for RSA < 3072 or 256-bit ECC |
| `strict` | RSA ≥ 3072, ECDSA P-384/P-521 (or Brainpool P-384+), Ed448, RFC 9580 v6 PQC | SHA-256+, SHA-3 | Fails closed (`UNVERIFIED`, exit `2`, no `--hash` fallback) |
| `pq` | RFC 9580 v6 Post-Quantum only (`ML-DSA-65+Ed25519`, `ML-DSA-87+Ed448`, `SLH-DSA`) | SHA-256+, SHA-3 | Fails closed (`UNVERIFIED`, exit `2`, no `--hash` fallback) |

Both `verify` and `pin` evaluate policies inside the pure-Go decision core
(`internal/verify.EnforceCryptoPolicy`). When a policy refuses a signed archive,
`veripkg` exits `2` immediately without falling back to `--hash`.

> **Ed448 caveat (GnuPG users):** Ed448 is accepted only as an RFC 9580 **v6**
> key (as produced by Sequoia or go-crypto). GnuPG 2.3+/2.4 generates Ed448 and
> X448 keys in the non-standard LibrePGP **v5** format, which `veripkg` does
> not support; `trust-key` refuses them with an explicit "OpenPGP v5 keys …
> are not supported" error (exit `1`). With GnuPG, sign with RSA ≥ 3072 or
> ECDSA P-384 to satisfy `strict`.

---

## 5. Honest Threat Boundaries & Current Limitations

1. **TOCTOU between verification and execution**: Checking a file in a shared
   world-writable directory (such as `/tmp`) and later running `sudo bash` on it
   leaves a time-of-check-to-time-of-use window if local unprivileged users can
   replace the file. Download and verify inside a private `0700` directory.
2. **Rollback / replay of legitimately signed sums**: `veripkg` verifies that a
   `SHA256SUMS` file is authentically signed today, not that it represents the
   latest upstream version (unless a monotonic version/pin policy is enforced).
3. **Format scope in v0.x**: Today `veripkg` supports detached OpenPGP
   signatures over `SHA256SUMS` and SHA-256 pins. It does not yet natively
   verify Sigstore bundles / GitHub Artifact Attestations (pair with
   `gh attestation verify`), direct artifact `.asc` signatures without a sums
   file, cleartext-signed checksums, or SHA-512 sumsfiles.
