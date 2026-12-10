# AGENTS.md

Guidance for AI coding agents working in this repository (`CLAUDE.md` imports
this file via `@AGENTS.md`).

## Build, test, lint

```bash
go build ./...                       # build
go test ./...                        # all tests (unit + in-process integration)
go test -run TestName ./pkg/path/    # a single test
./scripts/test-scenarios.sh --json --require-gpg  # full 43-scenario suite (see docs/TESTING.md)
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
and is the security core: every path that can print `VERIFIED` has a test. Any
change that could produce a passing tier without an independent anchor is a
regression, even if tests pass.

Exit codes are contract: `0` verified, `2` unverified/refused, `1` operational.

## Layout

I/O-free decision logic (`internal/verify`) is separated from orchestration/I/O
(`cmd/veripkg/verifyone.go`) and single-purpose units: `hasher`, `sumsfile`,
`pgp` (pure-Go OpenPGP; do not add a system `gpg` dependency), `keystore`,
`fetcher`, `manifest` (stdlib `encoding/json`, `veripkg.json`, no TOML).

- **No silent tier downgrade**: failed `--sums`/`--sig` checks always exit `2`
  and never fall back to `--hash` or manifest hashes. See `docs/SECURITY.md` for
  the full threat model and the 3 trust anchors.
- **Testing conventions**: tests are table-driven with runtime-generated crypto
  fixtures (no committed `testdata/`); `cmd/veripkg/integration_test.go` drives
  the CLI in-process via `run(args, stdout, stderr)`.

## Git, Atomic Commits & SemVer 2.0.0

- **Atomic Conventional Commits**: `<type>(<scope>): <imperative summary>` (`feat`, `fix`, `docs`, `test`, `chore`, `refactor`, `ci`). One logical change per commit; every commit builds and passes `go test -race ./...`, `go vet ./...`, and `gofmt -l .`.
- **Never mix in the same commit**:
  1. Structural refactor or rename
  2. Behavior change (`feat` / `fix`)
  3. Dependency or lockfile updates (`go.mod`, `go.sum`, Actions SHAs; keep Dependabot PRs isolated)
  4. Bulk formatting
- **Docs move with the code**: any change to a component's behavior, output, flags, exit codes, supported algorithms/formats, site, build, test or release process updates `README.md` (and any affected `docs/*.md`, `site/` copy, and the `CHANGELOG.md` `[Unreleased]` section) **in the same commit**. Before finishing a task, re-read the README sections touching what you changed; a feature or fix whose README is stale is not done.
- **No em dashes (—)** in anything you write here: docs, site copy, CLI messages, comments, commit messages. Use a comma, colon, semicolon, parentheses, or a new sentence. En dashes stay only for numeric ranges and quoted titles.
- **Safe agent Git hygiene**:
  - Never run `git add -A` or `git add .` blindly; inspect `git status` and `git diff` and stage explicit file paths.
  - Never run `git commit --amend` or `git push --force` unless explicitly requested (preserves immutable checkpoints and provenance).
  - Use `git worktree` when multiple agents work on the repo concurrently so uncommitted edits never bleed across commits.
  - Out-of-scope issues discovered while working go in a separate commit or are reported at the end, never folded into an unrelated commit.
- **Strict [SemVer 2.0.0](https://semver.org/)**:
  - `fix:`, `perf:`, `docs:`, `chore:`, `ci:` → `PATCH` (`0.x.Z`)
  - `feat:` → `MINOR` (`0.Y.0`)
  - `feat!:`, `fix!:`, or `BREAKING CHANGE:` → `MINOR` while `0.y.z`; `MAJOR` once `>= 1.0.0`
  - Never create or push a release tag (`vX.Y.Z`) until all CI checks (`test`, `lint`, `vulncheck`) are green on `main`.
  - Every release must document its main changes under `## [vX.Y.Z] - YYYY-MM-DD` in `CHANGELOG.md` before tagging (`release.yml` publishes via `scripts/release-notes.sh`).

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

### Disclosing veripkg's own vulnerabilities (pre-1.0)

While veripkg is in `0.y.z` pre-release with no known downstream users, do
**not** open, draft, or publish GitHub Security Advisories, and do not request
CVEs. Instead:

1. Fix the flaw in a normal `fix:` commit (with a regression test).
2. Record it under a `### Security` heading in that version's `CHANGELOG.md`
   entry, so it reaches the release notes: affected versions, impact, fix.

Formal advisories become appropriate once there are real users (a `1.0.0`
release or a known dependent), or when the maintainer explicitly asks for one.
Existing advisories (e.g. GHSA-h3h9-fmm2-j2h8) stay as they are.

## AI co-authorship in commits

Every commit an AI agent creates ends with a `Co-authored-by` trailer for that agent, after a blank line, so each commit shows which agent co-wrote it:

- Claude Code: `Co-Authored-By: Claude <model name> <noreply@anthropic.com>`
- Codex: `Co-authored-by: Codex <noreply@openai.com>`
- Google Antigravity: `Co-authored-by: Antigravity <antigravity@google.com>`

Only the agent that actually wrote the change signs it. Never add a trailer for another agent, and never rewrite published history to add trailers.
