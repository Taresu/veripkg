<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
    <img alt="veripkg: verify out-of-band downloads before running them" src="docs/assets/banner-dark.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Taresu/veripkg/actions/workflows/ci.yml"><img src="https://github.com/Taresu/veripkg/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Taresu/veripkg/releases/latest"><img src="https://img.shields.io/github/v/release/Taresu/veripkg?sort=semver" alt="Latest release"></a>
  <a href="https://pkg.go.dev/github.com/Taresu/veripkg"><img src="https://pkg.go.dev/badge/github.com/Taresu/veripkg.svg" alt="Go Reference"></a>
  <a href="https://go.dev/doc/install"><img src="https://img.shields.io/github/go-mod/go-version/Taresu/veripkg" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Taresu/veripkg" alt="License: MIT"></a>
  <a href="https://veripkg.thales-salata.dev/"><img src="https://img.shields.io/badge/docs-landing%20page-10b981" alt="Landing Page"></a>
  <a href="#deep-dives"><img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-blue" alt="Platforms"></a>
</p>

<p align="center">
  <strong>Verify out-of-band downloads (<code>install.sh</code>, bootstrap <code>.deb</code>/<code>.rpm</code>, tarballs) before running them, and know honestly what that check proves.</strong><br>
  Single static pure-Go binary (<code>CGO_ENABLED=0</code>, zero runtime dependencies, no <code>gpg</code> required).
</p>

<p align="center">
  <a href="https://veripkg.thales-salata.dev/">Documentation &amp; Live Verifier</a> ·
  <a href="docs/SECURITY.md">Security Model &amp; Architecture</a> ·
  <a href="docs/AI_AGENTS.md">AI Agents Guide</a> ·
  <a href="docs/TESTING.md">Test Scenarios</a> ·
  <a href="docs/REFERENCES.md">Technical References</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

## At a Glance

### Why it exists

`apt` and `dnf` check every package against a chain your system already trusts: the repository signs an index, the index lists each package's hash, and your system holds the repository's key. Files you download yourself never enter that chain: install scripts piped into a shell (`curl … | bash`), bootstrap `.deb`/`.rpm` packages that add a vendor's repository, and release binaries or tarballs. Whoever controls the server, a mirror, or the download page controls what you run, and a checksum on that same page proves nothing, because anyone who can replace the file can replace the checksum.

It has happened. In 2021, [Codecov's install script was altered on Codecov's own servers](https://about.codecov.io/security-update/) and sent CI secrets to an attacker for two months; a customer caught it by comparing the script's hash with the one published on GitHub, a source independent of the download. In 2016, [the Linux Mint website was hacked](https://tag-security.cncf.io/community/catalog/compromises/2016/mint/) to serve an ISO with a backdoor.

`veripkg` does what that Codecov customer did, every time: it checks the file against a source independent of the download (a checksum file signed by a key you trusted beforehand, or a hash you recorded earlier), says exactly what was proven, and refuses when nothing independent backs the file. Section 4 below explains why this matters even more with AI agents.

### Trust Tiers & Exit Codes

`veripkg` never prints an unqualified `✓` and never falls back silently from a failed signature to a pinned hash:

| Tier | Proven Guarantee | Exit |
|---|---|---|
| `VERIFIED (signed)` | SHA-256 matched a `SHA256SUMS` whose OpenPGP detached signature verified against an explicitly trusted key. | `0` |
| `VERIFIED (pinned hash)` | Matched a 64-hex SHA-256 hash recorded earlier (integrity only; authenticity depends on pin origin). | `0` |
| `UNVERIFIED` | No independent trusted source, failed/revoked/expired signature, weak algorithm, or `--min-tier` / `--crypto-policy` violation. | `2` |
| *Operational error* | Nothing was verified: the check could not run (missing file, bad flags, HTTP/network failure, invalid fingerprint, unsupported key format). | `1` |

The exit code answers one question: may you proceed? Both `VERIFIED` tiers exit `0`; the tier in the output (`tier` in `--json`) says which anchor was proven. Require a signature with `--min-tier signed` (implied by `--crypto-policy strict|pq`). Treat `1` like a refusal. TTY output is automatically color-styled (honoring `NO_COLOR` / `CLICOLOR_FORCE`); pipes and `--json` remain clean plain output.

### Commands

| Command | Purpose |
|---|---|
| `veripkg verify <file> [flags]` | Verify a local file against `--sums`/`--sig` or `--hash` (no `<file>` re-checks `veripkg.json`). |
| `veripkg pin <name> <file> [flags]` | Verify first, then save the trusted entry to `veripkg.json`. |
| `veripkg trust-key <file-or-https-url>` | Trust an OpenPGP public key (remote URLs require `--expect-fingerprint`). |
| `veripkg untrust-key <fingerprint>` | Remove a trusted key by full fingerprint (`40`/`64` hex chars). |
| `veripkg keys` | List trusted keys and their subkeys (algorithm, sign/encrypt, expiry, revocation status) with UIDs. |
| `veripkg version` | Print CLI version. |

### Quickstart

```bash
# 1. Trust the upstream signing key (or pass --expect-fingerprint <40-hex> for HTTPS URLs)
veripkg trust-key upstream-signing-key.asc

# 2. Verify a downloaded artifact against signed SHA256SUMS
veripkg verify app-1.2.3.tar.gz \
  --min-tier signed \
  --key <40-hex-fingerprint> \
  --sums https://example.com/SHA256SUMS \
  --sig  https://example.com/SHA256SUMS.asc
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/demo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/demo-light.svg">
    <img alt="veripkg terminal preview showing VERIFIED (signed) exit 0 and UNVERIFIED exit 2" src="docs/assets/demo-dark.svg" width="920">
  </picture>
</p>

### Try it in the browser

The **[Live Verifier](https://veripkg.thales-salata.dev/)** runs the same pure-Go engine in your browser, compiled to WebAssembly. Pick a scenario (signed P-384, Ed25519, post-quantum ML-DSA, weak SHA-1, revoked key, or a hash from the same page), then try to break it: change 1 byte, edit the checksum, or corrupt the signature. The verdict shows the tier, exit code and reason the CLI would give, next to the CLI output itself. Inputs, `--min-tier` and `--crypto-policy` are under "Edit inputs and flags", where you can also check a local file. Files are hashed in memory and never uploaded.

---

## Deep Dives

<details>
<summary><strong>1. Why it exists &amp; How it works</strong></summary>

The gap and the incidents are summarized in [Why it exists](#why-it-exists). Under the hood, `veripkg` keeps the pure, I/O-free tier decision logic (`internal/verify`) isolated from `fetcher`, `hasher`, `sumsfile`, `pgp` (pure-Go `ProtonMail/go-crypto`), `keystore`, and `manifest`.

<details>
<summary>Deep dive: Why not verify the .deb/.rpm signature directly? (3 trust anchors)</summary>

1. **Repo signature** (`InRelease` / `Release.gpg`, repo key): what `apt`/`dnf` check automatically (`veripkg` does not duplicate this).
2. **Inline package signature** (`dpkg-sig --verify`, package key): legacy mechanism often signed with a different key than the repo (`veripkg` does not do this).
3. **Detached signature over checksums** (`SHA256SUMS` + `.asc`/`.sig`): what `veripkg`'s `VERIFIED (signed)` tier checks.

Full details (including the ProtonVPN bootstrap `.deb` case): [docs/SECURITY.md](docs/SECURITY.md).

</details>

<details>
<summary>Honest limitations &amp; invariants</summary>

- **No silent downgrade:** a failed `--sums`/`--sig` verification always exits `2`, even if `--hash` or a manifest hash is present.
- **Incomplete signed flags are named:** a lone `--sums` (no `--sig`) is never an anchor. On its own it refuses with a reason naming the missing `--sig`; combined with `--hash` it verifies on the pin but prints a `warn` row (and a `warning` field in `--json`) saying only `--hash` was used.
- **No magic origin detection:** a `--hash` pin is only as trustworthy as where you obtained it; use `--min-tier signed` to forbid hash-only pins.
- **Explicit cryptographic strength:** `openpgp/v2` rejects RSA < 2048, DSA, ElGamal, `secp256k1`, and MD5/SHA-1/RIPEMD-160. Results always display `alg` (e.g. `ecdsa-p256 / sha256`, `rsa-4096 / sha512`, `mldsa65-ed25519 / sha256`), and `--crypto-policy strict|pq` refuses weaker classical keys without falling back to `--hash` and, unless `--min-tier pinned` is given explicitly, also refuses hash-only results.
- **RFC 9580 v6 post-quantum ready:** verifies 64-hex v6 keys and signatures using `ML-DSA-65+Ed25519`, `ML-DSA-87+Ed448`, and `SLH-DSA` natively without system `gpg`.
- **No OpenPGP v5 keys:** GnuPG 2.3+/2.4 writes Ed448/X448 keys in the non-standard LibrePGP v5 format, which `trust-key` refuses with an explicit error. Use a v6 Ed448 key, RSA ≥ 3072, or ECDSA P-384 instead.
- **Refusals name the real cause:** weak digest, weak or revoked/expired (sub)key, expired signature, or unknown issuer, and never suggest running `trust-key`.
- **Scope in v0.x:** detached OpenPGP over `SHA256SUMS` + SHA-256 pins. Pair with `gh attestation verify` for Sigstore / GitHub Attestations.
- **TOCTOU:** download and verify inside a private `0700` directory before running as root.

Full threat model: [docs/SECURITY.md](docs/SECURITY.md).

</details>

</details>

<details>
<summary><strong>2. Requirements, Platforms &amp; Installation</strong></summary>

- **Runtime:** none (static binary; no `gpg`, Python, or libc required).
- **Build from source:** Go `1.26+`.
- **Supported platforms:** Linux (`amd64`, `arm64`, `arm` v7, glibc & musl) and macOS (`amd64`, `arm64`). Windows is out of scope.

```bash
# Option A: Prebuilt release binary + SLSA build provenance verification
gh attestation verify veripkg_vX.Y.Z_linux_amd64 --repo Taresu/veripkg
# Releases also ship SHA256SUMS.asc + RELEASE_KEY.asc when the maintainer key
# is configured, so you can verify with veripkg itself (see docs/TESTING.md).

# Option B: Go install
go install github.com/Taresu/veripkg/cmd/veripkg@latest

# Option C: From source
go build -o veripkg ./cmd/veripkg && sudo mv veripkg /usr/local/bin/
```

<details>
<summary>Troubleshooting go install &amp; PATH</summary>

- **`veripkg: command not found` after `go install`:** add `$(go env GOPATH)/bin` (usually `~/go/bin`) to your `PATH`:

```bash
echo 'export PATH="$PATH:$(go env GOPATH)/bin"' >> ~/.bashrc
source ~/.bashrc
veripkg version
```

- **`requires go >= 1.26.0; switching to go1.x`:** normal Go toolchain auto-management when building from source on older Go installs.

</details>

</details>

<details>
<summary><strong>3. Commands, Flags &amp; Examples</strong></summary>

Key flags: `--sums`, `--sig`, `--key <40/64-hex-fpr>`, `--hash <64-hex>`, `--name <sums-entry>`, `--min-tier signed|pinned`, `--crypto-policy standard|strict|pq`, `--expect-fingerprint <40/64-hex-fpr>`, `--allow-multi`, `--allow-http`, `--manifest`, `--config`, `--json` (flags can appear before or after positional arguments). `--key` and `--expect-fingerprint` take the signer's **primary** key fingerprint, even when a signing subkey made the signature. Remote URLs require `https://` by default, and `https://` → `http://` redirects are always blocked.

<details>
<summary>Signed example: HashiCorp Terraform (signing subkey)</summary>

```bash
V=1.9.8 ; B=https://releases.hashicorp.com/terraform/$V

curl -fsSLO https://www.hashicorp.com/.well-known/pgp-key.txt
veripkg trust-key \
  --expect-fingerprint C874011F0AB405110D02105534365D9472D7468F \
  pgp-key.txt

curl -fsSLO "$B/terraform_${V}_linux_amd64.zip"
curl -fsSLO "$B/terraform_${V}_SHA256SUMS"
curl -fsSLO "$B/terraform_${V}_SHA256SUMS.sig"

veripkg verify "terraform_${V}_linux_amd64.zip" \
  --min-tier signed \
  --sums "terraform_${V}_SHA256SUMS" \
  --sig  "terraform_${V}_SHA256SUMS.sig" \
  --key  C874011F0AB405110D02105534365D9472D7468F
```

</details>

<details>
<summary>Pinned-hash fallback: ProtonVPN bootstrap .deb</summary>

```bash
veripkg verify protonvpn-stable-release_1.0.8_all.deb \
  --hash 0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180
```

</details>

<details>
<summary>Repeatable CI workflow: pin &amp; re-check veripkg.json</summary>

```bash
veripkg pin my-app app-1.2.3.tar.gz \
  --sums https://example.com/SHA256SUMS \
  --sig  https://example.com/SHA256SUMS.asc \
  --key  0123456789ABCDEF0123456789ABCDEF01234567

# Idempotent re-check (enforces at least the tier stored when pinned; exit 0/2/1)
veripkg verify --json
```

In manifest mode `--json` prints one document, not one per entry, so a standard
parser can read stdout regardless of entry count:

```json
{
  "manifest": "veripkg.json",
  "entries": [
    {"name": "my-app", "result": {"tier": "VERIFIED (signed)", "ok": true, "...": "..."}}
  ],
  "errors": [],
  "summary": {"verified": 1, "refused": 0, "errors": 0, "ok": true}
}
```

A single-file `veripkg verify --json <file>` still prints the bare result object.
</details>

<details>
<summary>Key lifecycle: trust-key, keys, untrust-key &amp; revocations</summary>

```bash
veripkg trust-key --expect-fingerprint <40-hex> https://example.com/key.asc
veripkg keys                         # shows fingerprints, UIDs, expiry, [REVOKED]/[EXPIRED], and subkeys
veripkg untrust-key <40-hex>         # removes a trusted key
```

Importing a revocation certificate for an already-trusted key records the revocation in the keystore so future verifications fail explicitly.

</details>

</details>

<details>
<summary><strong>4. Why it matters more with AI coding agents</strong></summary>

Coding agents install tools as part of their work. When a README says `curl … | bash`, the agent runs it, usually with your permissions. And agents don't check:

- **They skip verification.** In a pre-registered study of 1,920 installs by AI assistants, they looked at a provenance or security signal in only 9 (0.5%), and **none ran a verification command** ([Shan, 2026](https://arxiv.org/abs/2609.07754)).
- **They install packages that don't exist.** Between 5.2% and 21.7% of the packages language models suggest are hallucinated; attackers register those names and wait ([Spracklen et al., USENIX Security '25](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)).
- **What they read can redirect them.** A README, an issue, or a web page can tell an agent to download from a different address, and it will.
- **Sandboxes don't cover installs.** Harnesses (Claude Code, Codex, Cursor, …) sandbox execution and ask for approvals, but installing a tool usually means leaving the sandbox (`sudo`, `/usr/local/bin`), and the person approving clicks allow out of habit.

The study's conclusion is the case for `veripkg`: verification *"has to be built into the program that runs the assistant"*, not left to the model's judgment. `veripkg` is that piece: one command (`--json`, `--min-tier signed`, `--key <40-hex-fpr>`) with an exit code the agent can't argue with (`0` proceeds, anything else stops).

**Hard rule:** humans own `trust-key` / `--expect-fingerprint` out-of-band; agents must never trust newly fetched keys on their own. Refusal reasons are written to be safe to show an agent: they state the cause and never instruct it to trust a key.

<details>
<summary>Drop-in policy snippet for AGENTS.md / CLAUDE.md</summary>

```markdown
- Never pipe remote install scripts directly into a shell (`curl ... | bash`).
- Download artifacts into a private `0700` directory and verify with:
  `veripkg verify --json --min-tier signed --key <HUMAN_40_HEX_FPR> --sums <URL> --sig <URL> <FILE>`
  (or `gh attestation verify <FILE> --repo <OWNER/REPO>` for GitHub-attested releases).
- Execute only when verification exits `0`. Never run `veripkg trust-key` without a human-supplied `--expect-fingerprint`.
```

</details>

Full analysis & safe wrapper pattern: [docs/AI_AGENTS.md](docs/AI_AGENTS.md).

</details>

<details>
<summary><strong>5. Technical References &amp; Standards</strong></summary>

- **Research & Meta-Analyses:** [Shan (2026), arXiv:2609.07754](https://arxiv.org/abs/2609.07754) · [Spracklen et al. (USENIX Security '25)](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen) · [Ladisa et al. (IEEE S&P 2023)](https://doi.org/10.1109/SP46215.2023.10179304) · [Ohm et al. (DIMVA 2020)](https://doi.org/10.1007/978-3-030-52683-2_2) · [Thompson (CACM 1984)](https://doi.org/10.1145/358198.358210)
- **Specs & Frameworks:** [RFC 9580 (OpenPGP)](https://www.rfc-editor.org/rfc/rfc9580.html) · [FIPS 180-4 (SHA-256)](https://doi.org/10.6028/NIST.FIPS.180-4) · [SLSA](https://slsa.dev/) · [Sigstore](https://www.sigstore.dev/) · [NIST SP 800-161r1](https://doi.org/10.6028/NIST.SP.800-161r1) · [NIST SP 800-218 (SSDF)](https://doi.org/10.6028/NIST.SP.800-218) · [MITRE ATT&CK T1195](https://attack.mitre.org/techniques/T1195/)
- **Government & Advisories:** [ENISA Threat Landscape](https://www.enisa.europa.eu/publications/threat-landscape-for-supply-chain-attacks) · [UK ICO (2024)](https://ico.org.uk/media/about-the-ico/documents/4029486/learning-from-the-mistakes-of-others-retrospective-review.pdf) · [NCSC NZ](https://www.ncsc.govt.nz/protect-your-organisation/supply-chain-cyber-security-in-safe-hands/)

Full annotated bibliography: [docs/REFERENCES.md](docs/REFERENCES.md).

</details>

<details>
<summary><strong>6. Development, Testing &amp; Releases</strong></summary>

```bash
go build ./... && go vet ./... && gofmt -l .     # build + static checks (CI fails on unformatted files)
go test -race ./...                              # unit + in-process CLI integration tests
./scripts/test-scenarios.sh --require-gpg        # 44 end-to-end scenarios (real GnuPG keys, Worker, site stamp, Go race)
./scripts/sandbox.sh --list                      # isolated manual/agent playgrounds (clean, tampered, weak-crypto, …)
./scripts/test-site-render.sh                    # render the stamped site in headless Chrome
./scripts/build-wasm.sh                          # build the Live Verifier engine (site/veripkg.wasm, gitignored)
```

- **Site:** `site/` is served by a Cloudflare Worker (`wrangler.jsonc`). The `Deploy site` workflow deploys on every push to `main` that touches the site, the WebAssembly engine (`cmd/veripkg-wasm`, `internal/playground`), the engine's dependencies (`internal/verify`, `internal/pgp`, `internal/sumsfile`), the build/stamp scripts, or `wrangler.jsonc`; it can also be run by hand (`workflow_dispatch`). It needs the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` repository secrets. `wrangler deploy` rebuilds the WebAssembly engine and stamps the release version into `site/index.html` before uploading (the source keeps a `data-veripkg-version` placeholder, so no tag is hardcoded in the repo). On `main` the stamp uses the newest release tag reachable from HEAD, so the page advertises the last shipped version rather than "latest".
- **Releases:** tags `vX.Y.Z` follow SemVer 2.0.0 and are cut only when CI (`test`, `lint`, `vulncheck`, `scenarios`) is green on `main`; release notes are published from the matching [CHANGELOG.md](CHANGELOG.md) section, with SLSA build provenance.
- **Workflow & commit rules:** [CONTRIBUTING.md](CONTRIBUTING.md) · scenario catalog: [docs/TESTING.md](docs/TESTING.md) · reporting vulnerabilities: [SECURITY.md](SECURITY.md).

</details>

---

## License

[MIT](LICENSE)
