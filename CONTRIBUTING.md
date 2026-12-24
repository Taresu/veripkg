# Contributing to veripkg

Thanks for helping improve veripkg. This is a security tool, so the bar is
"correct and honest" over "clever." Contributions from humans and AI agents are
both welcome; see `AGENTS.md` for agent-specific notes.

## Development workflow

```bash
go build ./...                  # build
go test ./...                   # run unit + in-process integration tests
./scripts/test-scenarios.sh     # run all 44 human/agent test scenarios
go vet ./...                    # static checks
gofmt -w .                      # format (CI fails on any unformatted file)
```

Before opening a PR, make sure all of these pass. See [docs/TESTING.md](docs/TESTING.md) for the full 44-scenario matrix (`--blackbox-only`, `--group`, `--only`, `--json`, `--bin`). CI runs `gofmt` (as a check), `go vet`, `go test -race`, `scenarios`, `golangci-lint`, and `govulncheck`.

> **`go install` PATH gotcha:** if you install the CLI (`go install ./cmd/veripkg`
> or `...@latest`) and hit `veripkg: command not found`, Go's bin directory isn't
> on your `PATH`. Add it: `export PATH="$PATH:$(go env GOPATH)/bin"` (persist it in
> your shell rc). See the README's Troubleshooting section for details.

## The rule that matters most

`veripkg` must **never report a `VERIFIED` tier unless the expected value came
from a source independent of the download.** The decision logic is in
`internal/verify` and is deliberately I/O-free so it can be tested in isolation.
If you touch anything that can produce a passing tier:

- add a positive test for each path that can print `VERIFIED`, and
- add a negative test for each path that must **refuse**.

Exit codes are part of the public contract: `0` verified, `2` unverified/refused,
`1` operational error. Don't change them casually.

## Commits

- Use **Conventional Commits**: `feat:`, `fix:`, `docs:`, `test:`, `chore:`,
  `refactor:`, `ci:`, optionally scoped, e.g. `feat(cli):`, `test(pgp):`.
- Keep commits **atomic**: one self-contained logical change each, and every
  commit should build on its own.
- **Releases & Changelog**: every `vX.Y.Z` tag follows [SemVer 2.0.0](https://semver.org/) and must add synthesized notes under `## [vX.Y.Z] - YYYY-MM-DD` in [`CHANGELOG.md`](CHANGELOG.md) before tagging (`scripts/release-notes.sh` feeds the GitHub Release body automatically).
- **Optional release signing**: set the `RELEASE_GPG_PRIVATE_KEY` and `RELEASE_GPG_KEY_FINGERPRINT` repository secrets to publish `SHA256SUMS.asc` and `RELEASE_KEY.asc` alongside each release, so it can be verified with `veripkg verify --min-tier signed`. Without the secrets the release is attestation-only.
- **Site deploy is automatic**: the `Deploy site` workflow runs on pushes to `main` that touch `site/`, the WebAssembly engine, its dependencies, the build/stamp scripts, or `wrangler.jsonc`. It requires the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` repository secrets; without them the deploy job fails, so set them once. `wrangler deploy` rebuilds the WebAssembly engine and stamps the release version into `site/index.html` (see `scripts/stamp-site.sh`). To deploy a specific commit, run the workflow by hand (`workflow_dispatch`).

## Dependencies

Keep the dependency/supply-chain surface small: this is a security tool. In
particular, PGP verification is intentionally pure-Go (ProtonMail
`go-crypto/openpgp`); do not reintroduce a runtime dependency on system `gpg`.

## Reporting security issues

If you find a vulnerability, please **do not** file a public issue. Follow
[SECURITY.md](SECURITY.md) and report it via GitHub Private Vulnerability
Reporting (<https://github.com/Taresu/veripkg/security/advisories/new>).
