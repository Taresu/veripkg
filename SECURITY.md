# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` | Yes |
| `0.2.x` | No — upgrade to `0.3.x` |
| `< 0.2.0` | No — upgrade to `0.3.x` (fixes silent tier-downgrade and key-validation gaps) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report vulnerabilities privately via GitHub Private Vulnerability Reporting:
<https://github.com/Taresu/veripkg/security/advisories/new>

Include, when possible:
- A clear description of the issue and affected component/version.
- Reproduction steps or a minimal proof of concept.
- Security impact assessment (especially anything that violates the core invariant).

### Scope Highlights

High-priority security areas include:
- Any path that emits `VERIFIED` (`exit 0`) without an independent, validated trust anchor.
- Signature verification bypasses, silent tier downgrades, or key/revocation mishandling.
- Keystore, manifest (`veripkg.json`), or fetcher transport/redirect vulnerabilities.
- Release pipeline or build provenance attestation supply-chain issues.

For architecture and threat-model details, see [docs/SECURITY.md](docs/SECURITY.md).
