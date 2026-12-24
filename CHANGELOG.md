# Changelog

All notable changes to `veripkg` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres strictly to [Semantic Versioning 2.0.0](https://semver.org/).

## [Unreleased]

### Security
- **The Live Verifier page could blank itself.** `initVersionStamp` used `querySelectorAll("[data-veripkg-version]")`, which also matches `<html>` (it carries the same attribute as the version source). Assigning `textContent` to it replaced the entire document, so a visitor with JavaScript got a page with no `<body>`. The selector now excludes `html`, and `site/version-stamp.test.mjs` (run by scenario `G1`) fails if it regresses.

### Fixed
- **Site deploys apply the version stamp again.** The Cloudflare action installs wrangler with `npm i` in the repo root, leaving `package.json`, `package-lock.json` and `node_modules/` untracked. The stamp's dirty-tree guard counted untracked files, so every deploy skipped and the page served "latest". The guard now counts only tracked modifications.
- **Scenario G2 now actually exercises the stamp's dirty guard.** Its first version ran with an exact tag on HEAD, so the guard never ran and the test passed even against the buggy script.

### Changed
- **Removed `site/.nojekyll`**, an empty GitHub Pages leftover nothing reads now that the Worker serves `site/` directly.

---

## [v0.6.0] - 2026-12-24

**One parseable JSON document per invocation, honest handling of an incomplete `--sums`/`--sig` pair, and a release you can verify with veripkg itself.** Manifest re-checks no longer emit concatenated JSON, a lone `--sums` says it was ignored instead of silently falling through to `--hash`, the Live Verifier matches the CLI on an explicit `--min-tier pinned`, and releases can carry a signed `SHA256SUMS` when the maintainer key is configured.

### Fixed
- **`verify --json` in manifest mode now emits one JSON document.** Re-checking `veripkg.json` used to print one object per entry concatenated together, which no standard parser accepts. It now prints a single object with `manifest`, `entries`, `errors`, and `summary`, so wrappers and agents can decode stdout with one `json.Decode`/`JSON.parse`. A single-file `verify --json <file>` still prints the bare result object.
- **A lone `--sums` is no longer silent.** Passing `--sums` without `--sig` used to fall through to `--hash` (or refuse with a generic message) as if the sums file had been consulted. Alone it now refuses with a reason naming the missing `--sig`; with `--hash` it verifies on the pin and prints a `warn` row (`warning` in `--json`) that only `--hash` was used. Same behavior in the Live Verifier.
- **Live Verifier matches the CLI for an explicit `--min-tier pinned`.** The playground treated `pinned` as the default tier, so `--crypto-policy strict` plus `--min-tier pinned` and a hash refused in the browser while the CLI accepted it. Both now honor an explicit `pinned` choice (the playground gained a `min_tier_set` request field), and the command preview shows `--min-tier pinned` when it was chosen.
- **`veripkg keys` rejects stray arguments.** It used to accept and silently ignore any positional argument; it now exits `1` with a clear message, so a typo like `keys <fingerprint>` is not mistaken for a successful listing.
- **`--key` documents and reports the primary key.** `--key` and `--expect-fingerprint` match the signer's primary-key fingerprint even when a signing subkey made the signature. The help text and the mismatch reason now say so ("pass the signer primary-key fingerprint, not a subkey"), and a test proves a subkey signature is accepted with the primary fingerprint.

### Added
- **Optional signed releases:** when the `RELEASE_GPG_PRIVATE_KEY` and `RELEASE_GPG_KEY_FINGERPRINT` secrets are set, the release workflow now publishes `SHA256SUMS.asc` and `RELEASE_KEY.asc`, so the release can be verified with `veripkg verify --min-tier signed` instead of only `gh attestation verify`. Without the secrets the release is attestation-only, unchanged.

### Changed
- **Site deploys:** `wrangler deploy` now rebuilds the Live Verifier WebAssembly engine automatically, so the site can no longer ship without it or with a stale one. The GitHub Pages copy (which lacked the engine) was retired; the site is served only from `https://veripkg.thales-salata.dev/`.
- CLI messages no longer use em dashes (for example, the revocation reason is now `signing key or subkey has been REVOKED; do not trust this file`).
- **`SECURITY.md` supported versions:** now lists `0.6.x` (was `0.5.x`).

### Changed (site)
- **Automatic deploys:** a new `Deploy site` workflow deploys the Worker on every push to `main` that touches `site/`, the WebAssembly engine (`cmd/veripkg-wasm`, `internal/playground`), its dependencies, the build/stamp scripts, or `wrangler.jsonc`, and can be run by hand. It needs the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` secrets.
- **No hardcoded release tag:** `site/index.html` now carries a `data-veripkg-version` placeholder instead of a fixed tag. `scripts/stamp-site.sh` fills it from the git tag during `wrangler deploy`, so the install snippet points at the released version. On `main` (no tag on HEAD) it falls back to the newest reachable tag. The stamp is idempotent, skips when the checkout has uncommitted changes outside `site/index.html`, and clears the attribute so the page shows "latest" when there is no tag at all.
- **HSTS:** the Cloudflare Worker now sends `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses (and not over plain HTTP, so `wrangler dev` is unaffected).
- **Calmer Live Verifier:** one scenario selector, a large verdict (tier, exit code, reason) as the focal point, and "Change 1 byte / Edit the checksum / Corrupt the signature" as the main actions; inputs and flags move into a collapsed "Edit inputs and flags" panel. Green is reserved for `VERIFIED`, monospace for real commands and hashes, and the hero drops the duplicate tech row and GitHub button. Fixes a "Loading WASM..." button that stayed visible after the engine loaded, and the mobile header wrapping onto three lines.

### Documentation
- **Why it exists:** the site and README now explain why package managers can't check files you download yourself (install scripts, bootstrap packages, release tarballs), with two real incidents (Codecov 2021, Linux Mint 2016), and make a clearer case for using veripkg with AI agents.
- README now covers the Live Verifier (updated for the redesigned flow), the exit-code contract (including `1`), OpenPGP v5 key limitations, refusal-reason guarantees, and a development/testing/release section.
- Site copy matches: `keys` subkeys, strict/pq signature requirement, RIPEMD-160 rejection, v5 key caveat, refusal-reason guarantee, and links to Test Scenarios, Changelog, and Contributing.
- Scenario suite grew to 44 (new `G2` covers the site version stamp).

---

## [v0.5.0] - 2026-12-10

**Strict policies now demand signatures, clearer refusal reasons, subkey visibility, and the in-browser Live Verifier.** `--crypto-policy strict|pq` no longer passes on a pinned hash alone, cryptographic refusals name their real cause instead of suggesting `trust-key`, `veripkg keys` shows subkeys and their status, and the pure-Go engine now runs in the browser via WebAssembly.

### ⚠ Breaking changes
- **`--crypto-policy strict` and `pq` imply `--min-tier signed` (#7):** `verify` and `pin` with one of these policies and only `--hash` now exit `2` (reason `crypto policy … requires a signed result`) instead of `0`. Pass `--min-tier pinned` explicitly to keep accepting a pinned hash under those policies. Applies to manifest re-checks run with these flags and to the Live Verifier.

### Fixed
- **Accurate refusal reasons (#4):** MD5/RIPEMD-160 digests and weak or revoked signing subkeys are now reported as a weak algorithm or a revoked/expired subkey, instead of an "unknown issuer" message telling users to run `trust-key` on an already-trusted key. The duplicated `signature verification failed:` prefix is gone, and no refusal reason suggests `trust-key` anymore.
- **GnuPG Ed448/X448 keys (#6):** OpenPGP v5 keys (GnuPG 2.3+/2.4) are refused with an explicit "not supported" error naming the alternatives (v6 keys, RSA ≥ 3072, ECDSA P-384), and `docs/SECURITY.md` documents the caveat.
- **Flaky scenario D7 (#5):** the short-lived key test uses a near-instant Ed25519 key and waits for its recorded expiry.

### Added
- **Subkeys in `veripkg keys` (#8):** each trusted key lists its subkeys with fingerprint, algorithm, sign/encrypt capabilities, expiry, and `[REVOKED]`/`[EXPIRED]`.
- **Live Browser Verifier (Go WebAssembly):** compiled the pure-Go engine (`internal/playground` + `cmd/veripkg-wasm`) to WebAssembly and integrated it above the fold as **Live Verifier** at `https://veripkg.thales-salata.dev/` with real P-384, Ed25519, RFC 9580 v6 `ML-DSA-65+Ed25519`, weak SHA-1, revoked-key, and same-page presets, 1-click tampering controls, local file hashing in browser memory, and sun/moon theme toggle.
- **43-scenario end-to-end suite:** added [`scripts/test-scenarios.sh`](scripts/test-scenarios.sh) and [`docs/TESTING.md`](docs/TESTING.md) covering CLI tiers, no-silent-downgrade checks, real GnuPG algorithm/revocation/expiry matrices, manifest safety, `--json` contracts, Worker CSP tests, and Go race tests, wired into CI (`scenarios` and WebAssembly build jobs).
- **6 interactive local sandboxes:** added [`scripts/sandbox.sh`](scripts/sandbox.sh) to provision isolated temporary playgrounds (`clean`, `tampered`, `weak-crypto`, `revoked-expired`, `manifest-attack`, `ai-agent-gate`).
- **Release notes from `CHANGELOG.md`:** GitHub Releases publish the matching changelog section via `scripts/release-notes.sh`.

### Documentation
- The site's trust-contract table lists exit code `1` (operational error) and explains that both `VERIFIED` tiers exit `0` while the tier says which anchor was proven.

### Security & Testing
- Added end-to-end DSA-2048 (`L2048N256`) signature rejection regression test in `internal/pgp` and refused AI training crawlers in `site/robots.txt`.

---

## [v0.4.0] - 2026-12-09

**Cryptographic hardening, native RFC 9580 v6 Post-Quantum OpenPGP support, and custom-domain documentation.** Migrated signature verification to `ProtonMail/go-crypto/openpgp/v2` so weak algorithms are rejected unconditionally rather than ignored, surfaced algorithm/digest metadata on every signed result, and added strict/post-quantum policy enforcement.

### Security
- **Migrated `internal/pgp` and `internal/keystore` to `openpgp/v2`:** unconditionally rejects RSA < 2048 bits, DSA, ElGamal, `secp256k1`, MD5, SHA-1, and RIPEMD-160, and enforces current-time (`now`) primary and subkey revocation/expiry checks.
- **Added RFC 9580 v6 & Post-Quantum OpenPGP support:** verifies 64-hex v6 keys and signatures using `ML-DSA-65+Ed25519`, `ML-DSA-87+Ed448`, and `SLH-DSA` natively without system `gpg`.
- **Algorithm visibility & `--crypto-policy`:** outputs `alg` + advisory `note` in human tree output (`signature_algorithm`, `primary_algorithm`, `hash_algorithm`, `post_quantum`, `crypto_advisory` in `--json`; `[alg]` / `[PQ]` in `veripkg keys`), and adds `--crypto-policy standard|strict|pq` (persisted in `veripkg.json`) without falling back to `--hash`.

### Fixed
- **Interspersed CLI flags (#2):** accept flags before or after positional arguments across `verify`, `pin`, `trust-key`, `untrust-key`, and `keys`.
- **Accurate academic citation (#3):** refined references to Shan (2026, `arXiv:2609.07754`) across `README.md`, `docs/AI_AGENTS.md`, and the landing page to match exact measured bounds.

### Added
- Deployed the landing page on custom domain `https://veripkg.thales-salata.dev/` via Cloudflare Worker with optically centered SVG favicon and strict CSP headers.

---

## [v0.3.0] - 2026-12-09

**Visual CLI overhaul, zero-dependency landing page, and contributor workflow rules.** Upgraded terminal output and repository presentation while formalizing atomic commit and strict SemVer 2.0.0 standards.

### Added
- **TTY-aware colored tree CLI output:** renders structured trust-tier trees, respects `NO_COLOR` / `CLICOLOR_FORCE`, and keeps `--json` and pipes clean.
- **Zero-dependency landing page & dark/light SVG visuals:** added adaptive README SVG hero banner and terminal previews (`docs/assets/`) alongside the initial static site.
- **Repository governance:** unified agent instructions (`AGENTS.md` / `CLAUDE.md`) and documented atomic Conventional Commits and strict SemVer 2.0.0 rules.

---

## [v0.2.0] - 2026-12-09

**Security hardening milestone and SLSA provenance.** Eliminated silent trust-tier downgrades, tightened remote fetching and keystore boundaries, and added SHA-pinned CI supply-chain controls.

### Security & Breaking Changes
- **No silent tier downgrade (`feat(cli)!`):** failed `--sums`/`--sig` checks always exit `2` (`UNVERIFIED`), never falling back silently to `--hash` or manifest pins; added `--min-tier signed` enforcement and `untrust-key` command.
- **Hardened HTTPS fetcher (`fix(fetcher)!`):** requires `https://` by default, blocks `https://` → `http://` downgrade redirects, and enforces strict response size limits (`--allow-http` opt-in).
- **Hardened keystore & parser (`feat(keystore)!`, `fix(sumsfile,manifest)!`):** tightened file permissions, added key `Inspect`/revocation/expiry handling, required full fingerprints on remote `trust-key` (`--expect-fingerprint`), rejected duplicate `SHA256SUMS` entries, and blocked manifest path traversal (`../` and absolute paths).
- **Supply-chain hardening:** pinned GitHub Actions by commit SHA, added `govulncheck` + `actions/attest-build-provenance` (SLSA) to releases, added `SECURITY.md` & Dependabot, and bumped `cloudflare/circl` to `v1.6.3` (`GO-2026-4550`).

### Fixed
- Preserved OpenPGP armored verification error classifications (revoked, expired, weak algorithm, unknown issuer) and enforced strict constant-time hash comparisons.

### Docs
- Restructured `README.md` with nested details and added `docs/SECURITY.md`, `docs/AI_AGENTS.md`, and `docs/REFERENCES.md`.

---

## [v0.1.4] - 2026-08-20

**Static analysis in CI and installation polish.**

### Added / Changed
- Adopted `golangci-lint` in CI and tightened error handling on stream closes and writes.
- Added `go install` `PATH` and Go toolchain troubleshooting guidance to `README.md`, `AGENTS.md`, and `CONTRIBUTING.md`.

---

## [v0.1.3] - 2026-08-20

**Build metadata reporting and contributor onboarding.**

### Added / Fixed
- Reported real module version via Go build info (`runtime/debug`) when installed via `go install`.
- Added ASCII wordmark banner to CLI help/`version` and `README.md`, plus initial `AGENTS.md` and `CONTRIBUTING.md`.

---

## [v0.1.2] - 2026-08-20

**Cross-platform release matrix and signing-subkey test coverage.**

### Added / Tested
- Expanded static `CGO_ENABLED=0` release binaries to include `linux/arm`, `darwin/amd64`, and `darwin/arm64`.
- Added regression test verifying OpenPGP signing-subkey resolution (`internal/pgp`).

---

## [v0.1.1] - 2026-08-20

**Canonical module rename and real-world signed workflow guide.**

### Changed / Docs / CI
- Renamed Go module path to `github.com/Taresu/veripkg` and updated repository links.
- Added HashiCorp Terraform signed-tier verification example and updated CI `checkout`/`setup-go` actions to v7.

---

## [v0.1.0] - 2026-08-20

**Initial public release of `veripkg`.** Pure-Go CLI for verifying out-of-band downloads (`install.sh`, bootstrap `.deb`/`.rpm`, tarballs) without external `gpg` or runtime dependencies.

### Added
- Pure I/O-free trust-tier decision core (`internal/verify`) distinguishing `VERIFIED (signed)`, `VERIFIED (pinned hash)`, and `UNVERIFIED` (exit codes `0` / `2` / `1`).
- Pure-Go detached OpenPGP verification (`internal/pgp`), explicit fingerprint keystore (`internal/keystore`), `SHA256SUMS` parser (`internal/sumsfile`), bounded fetcher (`internal/fetcher`), SHA-256 hasher (`internal/hasher`), and `veripkg.json` manifest (`internal/manifest`).
- Initial CLI subcommands (`verify`, `pin`, `trust-key`, `keys`), in-process CLI integration tests, and automated CI + release workflows.

[Unreleased]: https://github.com/Taresu/veripkg/compare/v0.6.0...HEAD
[v0.6.0]: https://github.com/Taresu/veripkg/compare/v0.5.0...v0.6.0
[v0.5.0]: https://github.com/Taresu/veripkg/compare/v0.4.0...v0.5.0
[v0.4.0]: https://github.com/Taresu/veripkg/compare/v0.3.0...v0.4.0
[v0.3.0]: https://github.com/Taresu/veripkg/compare/v0.2.0...v0.3.0
[v0.2.0]: https://github.com/Taresu/veripkg/compare/v0.1.4...v0.2.0
[v0.1.4]: https://github.com/Taresu/veripkg/compare/v0.1.3...v0.1.4
[v0.1.3]: https://github.com/Taresu/veripkg/compare/v0.1.2...v0.1.3
[v0.1.2]: https://github.com/Taresu/veripkg/compare/v0.1.1...v0.1.2
[v0.1.1]: https://github.com/Taresu/veripkg/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/Taresu/veripkg/releases/tag/v0.1.0
