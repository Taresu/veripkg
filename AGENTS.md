# AGENTS.md

Guidance for AI coding agents working in this repository (`CLAUDE.md` imports
this file via `@AGENTS.md`).

## Build, test, lint

```bash
go build ./...                       # build
go test ./...                        # all tests (unit + in-process integration)
go test -run TestName ./pkg/path/    # a single test
go vet ./... && gofmt -l .           # must be clean; gofmt -w . to fix
```

CI runs `gofmt` (fails on any unformatted file), `go vet`, and `go test -race`.
Match that locally before proposing changes.

If you `go install ./cmd/veripkg` (or `...@latest`) and the `veripkg` command is
not found, Go's bin dir isn't on `PATH`: `export PATH="$PATH:$(go env GOPATH)/bin"`.

## The one invariant you must not weaken

`veripkg` verifies files downloaded **outside** the package manager and reports a
trust tier. **Never emit a `VERIFIED` result unless the expected value came from a
source independent of the download.** A hash from the same page as the file is
`UNVERIFIED`. The tier-decision logic lives in `internal/verify` (pure, no I/O)
and is the security core — every path that can print `VERIFIED` has a test. Any
change that could produce a passing tier without an independent anchor is a
regression, even if tests pass.

Exit codes are contract: `0` verified, `2` unverified/refused, `1` operational.

## Layout

I/O-free decision logic (`internal/verify`) is separated from orchestration/I/O
(`cmd/veripkg/verifyone.go`) and single-purpose units: `hasher`, `sumsfile`,
`pgp` (pure-Go OpenPGP — do not add a system `gpg` dependency), `keystore`,
`fetcher`, `manifest` (stdlib `encoding/json`, `veripkg.json`, no TOML).

- **No silent tier downgrade**: failed `--sums`/`--sig` checks always exit `2`
  and never fall back to `--hash` or manifest hashes. See `docs/SECURITY.md` for
  the full threat model and the 3 trust anchors.
- **Testing conventions**: tests are table-driven with runtime-generated crypto
  fixtures (no committed `testdata/`); `cmd/veripkg/integration_test.go` drives
  the CLI in-process via `run(args, stdout, stderr)`.

## Commit conventions

- **Conventional Commits** (`feat:`, `fix:`, `docs:`, `test:`, `chore:`,
  `refactor:`, `ci:`; scopes like `feat(cli):` welcome).
- **Atomic**: one self-contained logical change per commit; each commit builds.

See `CONTRIBUTING.md` for the full workflow.

## Continuous GitHub Security Review

Regularly audit and remediate all six GitHub Security surfaces via `gh api`:

- Overview: `https://github.com/Taresu/veripkg/security` (`repos/Taresu/veripkg` -> `security_and_analysis`)
- Dependabot alerts: `gh api 'repos/Taresu/veripkg/dependabot/alerts?state=open'`
- Code Scanning alerts: `gh api 'repos/Taresu/veripkg/code-scanning/alerts?state=open'`
- Security Advisories: `gh api repos/Taresu/veripkg/security-advisories`
- Secret Scanning alerts: `gh api 'repos/Taresu/veripkg/secret-scanning/alerts?state=open'`
- Security Policy & Private Reporting: `SECURITY.md` + `gh api repos/Taresu/veripkg/private-vulnerability-reporting`

Keep Go dependencies (`go.mod`/`go.sum`) and SHA-pinned GitHub Actions up to date (backed by `.github/dependabot.yml` and `govulncheck` in CI) and fix reachable vulnerabilities before releasing.
