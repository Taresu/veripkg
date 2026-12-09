# Technical References & Bibliography

Curated external standards, peer-reviewed research, government advisories, and
foundational literature underpinning `veripkg`'s threat model and design.

---

## 1. Peer-Reviewed Research & Meta-Analyses (Supply Chain & AI Agents)

- **Pengyin Shan (Sep 2026, NCSA/UIUC)** — *Do AI Coding Assistants Check Before They Install? A Pre-Registered Demand-Side Audit of Trust Signals in the Research Software Supply Chain* — [arXiv:2609.07754](https://arxiv.org/abs/2609.07754)
  - Pre-registered audit of 1,920 trials across 6 projects and 3 models using two custom harnesses ("gated" and "autonomous") performing `pip`-style local source-checkout installs inside offline (`--network none`) Docker containers, scored from container logs: assistants opened a provenance/safety signal in only **9/1,920 trials (0.5%)**, and per the abstract, **"no trial in any model ran a verification command"** (where verification was measured by opening a signal), showing no measurable effect from signal presence (`p = 0.50`). A separate descriptive frontier supplement noted no advantage for pricier models, concluding that verification `"has to be built into the program that runs the assistant"`.

- **Joseph Spracklen, Raveen Wijewickrama, A H M Nazmus Sakib, Anindya Maiti, Bimal Viswanath, Murtuza Jadliwala (USENIX Security '25, Aug 2025)** — *We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs* — [USENIX Security '25](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen) (34th USENIX Security Symposium, ISBN `978-1-939133-52-6`)
  - Evaluated 576,000 generated code samples across 16 LLMs, finding **5.2%** (commercial) to **21.7%** (open-source) hallucinated package names (205,474 unique names) — enabling **slopsquatting** attacks against automated installation flows.

- **Piergiorgio Ladisa, Henrik Plate, Matias Martinez, Olivier Barais (IEEE S&P 2023)** — *SoK: Taxonomy of Attacks on Open-Source Software Supply Chains* — [DOI: 10.1109/SP46215.2023.10179304](https://doi.org/10.1109/SP46215.2023.10179304) · [arXiv:2204.04008](https://arxiv.org/abs/2204.04008)
  - Systematization of Knowledge mapping attack vectors across open-source development, build, and distribution stages — clarifying why same-origin hashes fail against compromised distribution channels.

- **Marc Ohm, Henrik Plate, Arnold Sykosch, Michael Meier (DIMVA 2020)** — *Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks* — [DOI: 10.1007/978-3-030-52683-2_2](https://doi.org/10.1007/978-3-030-52683-2_2) · [arXiv:2005.09535](https://arxiv.org/abs/2005.09535)
  - Empirical dataset and taxonomy of malicious open-source packages and install-time payloads, illustrating the risk of unverified install hooks and out-of-band scripts.

- **Ken Thompson (CACM 1984)** — *Reflections on Trusting Trust* — [DOI: 10.1145/358198.358210](https://doi.org/10.1145/358198.358210)
  - Foundational Turing Award lecture on why trust anchors cannot be bootstrapped purely from the artifact being inspected.

---

## 2. Standards, RFCs & Cryptographic Specifications

- **RFC 9580 (2024)** — *OpenPGP* — [RFC Editor](https://www.rfc-editor.org/rfc/rfc9580.html) · [DOI: 10.17487/RFC9580](https://doi.org/10.17487/RFC9580)
  - Specification for OpenPGP keys, subkeys, detached signatures, fingerprints, and revocations used by `veripkg`'s signed tier (via `ProtonMail/go-crypto`).

- **FIPS 180-4** — *Secure Hash Standard (SHS / SHA-256)* — [DOI: 10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4)
  - Standard defining SHA-256 used for artifact digest calculation and `SHA256SUMS` comparison.

- **SLSA (Supply-chain Levels for Software Artifacts)** — [slsa.dev](https://slsa.dev/)
  - Framework defining build provenance levels and verifiable provenance guarantees for distributed binaries.

- **Sigstore (Fulcio & Rekor)** — [sigstore.dev](https://www.sigstore.dev/) · [docs.sigstore.dev](https://docs.sigstore.dev/)
  - Keyless OIDC-based signing and transparency log ecosystem complementing traditional static OpenPGP keys.

- **GitHub Artifact Attestations** — [GitHub Docs](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
  - Cryptographic SLSA build provenance attestations published by `veripkg`'s own release workflow (`actions/attest-build-provenance`) and verifiable via `gh attestation verify`.

- **NIST SP 800-161 Rev. 1** — *Cybersecurity Supply Chain Risk Management Practices for Systems and Organizations* — [DOI: 10.6028/NIST.SP.800-161r1](https://doi.org/10.6028/NIST.SP.800-161r1)
  - Federal C-SCRM guidance (including NIST C-SCRM *Workshop Brief on Cyber Supply Chain Best Practices* principles: assume breach, combine people/process controls with technical enforcement).

- **NIST SP 800-218 (SSDF)** — *Secure Software Development Framework* — [DOI: 10.6028/NIST.SP.800-218](https://doi.org/10.6028/NIST.SP.800-218)
  - Secure software development practices covering provenance verification, release integrity, and toolchain hardening.

- **MITRE ATT&CK T1195** — *Supply Chain Compromise* — [attack.mitre.org/techniques/T1195](https://attack.mitre.org/techniques/T1195/)
  - Adversarial tactics and techniques covering compromise of software dependencies, development tools, and distribution mechanisms.

---

## 3. Government & Regulatory Guidance

- **ENISA** — *Threat Landscape for Supply Chain Attacks* — [ENISA Publication](https://www.enisa.europa.eu/publications/threat-landscape-for-supply-chain-attacks)
  - European Union Agency for Cybersecurity analysis of supply-chain compromise patterns, supplier trust exploitation, and mitigation controls.

- **UK Information Commissioner's Office (ICO, May 2024)** — *Learning from the mistakes of others – A retrospective review* (Supply Chain Attacks, pp. 30–36) — [ICO Report PDF](https://ico.org.uk/media/about-the-ico/documents/4029486/learning-from-the-mistakes-of-others-retrospective-review.pdf)
  - Regulatory retrospective analyzing real-world supply chain compromises, third-party vendor trust assumptions, and malicious code injection.

- **NCSC New Zealand (GCSB)** — *Supply Chain Cyber Security: In Safe Hands* — [NCSC NZ Guidance](https://www.ncsc.govt.nz/protect-your-organisation/supply-chain-cyber-security-in-safe-hands/)
  - Practical guidance on managing third-party software and supplier verification risk.

---

## 4. Vendor Educational Overviews *(non-independent primers)*

- **Trend Micro (Nov 2025, PT-BR)** — Introductory overviews on supply chain compromise, ATT&CK mapping, and common attack categories:
  - [Supply Chain Attack](https://www.trendmicro.com/pt_br/what-is/cyber-attack/supply-chain-attack.html)
  - [O que é o MITRE ATT&CK Framework?](https://www.trendmicro.com/pt_br/what-is/cyber-attack/mitre-attack-framework.html)
  - [Top 15 Tipos Mais Comuns de Ciberataques](https://www.trendmicro.com/pt_br/what-is/cyber-attack/types-of-cyber-attacks.html)
