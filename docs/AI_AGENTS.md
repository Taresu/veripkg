# Using `veripkg` in the Era of AI Coding Agents

As developers increasingly ask coding agents (`Claude Code`, `Codex`, `Cursor`,
`Antigravity`, etc.) to scaffold tools, install CLIs, and run setup commands
instead of visiting vendor websites manually, a natural question arises:

> **Do modern AI agent harnesses already protect package and binary
> installations out of the box, or does `veripkg` still matter?**

---

## 1. The 2026 Reality Check: What Harnesses Do (and Don't Do)

Modern agent harnesses rely primarily on **execution sandboxing** (e.g., Linux
`bubblewrap`, macOS Seatbelt, workspace path restrictions) and **human approval
prompts**. That limits blast radius *after* code runs locally, **but harnesses do
not verify cryptographic provenance before installing software.**

Empirical security research confirms the gap:

1. **AI agents rarely inspect provenance signals on their own**
   - In *Do AI Coding Assistants Check Before They Install? A Pre-Registered
     Demand-Side Audit of Trust Signals in the Research Software Supply Chain*
     ([arXiv:2609.07754](https://arxiv.org/abs/2609.07754), Pengyin Shan, 2026),
     across **1,920 pre-registered trials** covering 6 projects and 3 models
     inside two custom harnesses ("gated" and "autonomous") performing
     `pip`-style installs of modified local source checkouts in offline Docker
     containers (`--network none`), assistants opened a provenance/safety signal
     in only **9/1,920 trials (0.5%)**, and as the abstract states, **"no trial
     in any model ran a verification command"** (where the measured check
     outcome was opening a provenance signal). In a smaller descriptive frontier
     supplement (outside the pre-registered arms), more expensive frontier
     models did not outperform cheaper ones.
   - Conclusion from the paper: publishing provenance metadata is not enough:
     **verification "has to be built into the program that runs the assistant"**,
     not left to model discretion.

2. **Package hallucinations and slopsquatting**
   - In *We Have a Package for You!* ([USENIX Security '25](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen), Spracklen et al.),
     across **576,000 generated code samples**, **5.2%** of packages suggested by
     commercial LLMs and **21.7%** from open-source LLMs did not exist, enabling
     **slopsquatting**, where attackers pre-register repeatedly hallucinated
     package names.

3. **Prompt injection & approval fatigue**
   - Indirect prompt injection inside cloned READMEs, web pages, or issue
     comments can steer an agent toward an attacker-controlled download URL.
   - Because installing host tools (`apt`, `dpkg`, `/usr/local/bin`) often
     requires leaving the sandbox, developers frequently click "Approve" on
     `curl | bash` or `wget && sudo dpkg -i` out of fatigue. HTTPS only verifies
     transport to the URL the agent chose, not that the binary is authentic.

---

## 2. Where `veripkg` Makes Sense with AI Agents

`veripkg` is useful in agentic workflows **specifically as a deterministic,
non-LLM policy gate** for out-of-band downloads (bootstrap `.deb`/`.rpm`,
standalone release tarballs/binaries, install scripts):

- **Deterministic exit codes**: `0` verified, `2` unverified/refused, `1`
  operational error.
- **Machine-readable `--json` output**: always exactly one JSON document per
  invocation (a single result object, or one aggregate with `entries` and
  `summary` when re-checking a manifest), so a wrapper never has to stitch
  concatenated objects. Easy for wrapper scripts, hooks, or
  subagents to audit before execution.
- **Strict tier enforcement (`--min-tier signed`)**: blocks pinned-hash
  fallbacks and enforces cryptographic signatures tied to an explicit `--key`
  fingerprint. `--crypto-policy strict` or `pq` implies the same requirement,
  so a hash-only result never satisfies a strict policy by accident.
- **Idempotent manifests (`veripkg.json`)**: a human pins trusted out-of-band
  tools once, commits `veripkg.json` to Git, and agents re-verify with
  `veripkg verify --min-tier signed --json` without guessing URLs or hashes.

---

## 3. Where `veripkg` Does NOT Help (Critical Guardrails)

1. **Never let an agent mint its own trust anchor**:
   - Do **not** allow an agent to run `veripkg trust-key` autonomously on a
     newly fetched key without human out-of-band verification. If an attacker
     swaps both the binary and the key on a page, an agent trusting that key
     defeats the entire check.
   - Always require `--expect-fingerprint <40-hex-fpr>` supplied by a human (or
     pre-loaded in `~/.config/veripkg` by an administrator).
2. **Not a registry package manager guard**:
   - `veripkg` does not prevent `npm`/`pip`/`cargo` slopsquatting. Use
     lockfiles, registry allowlists/mirrors, and native package provenance checks
     for language dependencies.
3. **Not yet a Sigstore verifier**:
   - Many 2026 tools (including `veripkg` itself) publish **GitHub Artifact
     Attestations / Sigstore** instead of OpenPGP `SHA256SUMS`. Until `veripkg`
     supports Sigstore natively, pair it with `gh attestation verify` (or
     `cosign verify-blob`) for Sigstore-only upstreams.

---

## 4. Recommended Setup for AI Agent Harnesses

### A. Drop-in rule for `AGENTS.md` / `CLAUDE.md`

```markdown
## Out-of-band download verification
- Never run `curl ... | bash` or install standalone binaries/scripts directly.
- Download artifacts to a private directory, then run:
  `veripkg verify --json --min-tier signed --key <HUMAN_PROVIDED_40_HEX_FPR> --sums <URL> --sig <URL> <FILE>`
  (or `gh attestation verify <FILE> --repo <OWNER/REPO>` for GitHub-attested releases).
- Proceed with installation ONLY if the verifier exits `0`.
- Never run `veripkg trust-key` without an explicit human-provided `--expect-fingerprint`.
```

### B. Safe agent execution pattern

```bash
workdir=$(mktemp -d)
chmod 700 "$workdir"
curl -fsSLo "$workdir/tool.tar.gz" "https://releases.example.com/tool.tar.gz"

# Gate execution strictly on exit code 0 + signed tier + pinned full fingerprint
if veripkg verify --json --min-tier signed \
     --key 0123456789ABCDEF0123456789ABCDEF01234567 \
     --sums https://releases.example.com/SHA256SUMS \
     --sig  https://releases.example.com/SHA256SUMS.asc \
     "$workdir/tool.tar.gz"; then
  echo "Verified: safe to proceed"
else
  echo "Refused (exit $?): aborting installation" >&2
  exit 1
fi
```
