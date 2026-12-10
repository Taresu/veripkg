package verify

import (
	"fmt"
	"strconv"
	"strings"
)

// CryptoPolicy controls minimum cryptographic strength accepted for signed
// verification (TierSigned). Policies never promote UNVERIFIED or pinned-hash
// results; stricter policies only enforce stricter refusal criteria. strict
// and pq also require a signed result unless the caller explicitly accepts a
// lower minimum tier (see EnforcePolicyMinTier).
type CryptoPolicy int

const (
	// PolicyStandard accepts openpgp/v2 baseline algorithms (RSA >= 2048,
	// ECDSA P-256+, Ed25519, Ed448, and v6 PQC; SHA-256+/SHA3) while attaching a
	// non-blocking advisory note for classical 256-bit ECC or RSA < 3072 keys.
	PolicyStandard CryptoPolicy = iota
	// PolicyStrict requires RSA >= 3072, ECDSA P-384/P-521 (or Brainpool P-384+),
	// Ed448, or post-quantum algorithms, plus SHA-256/SHA-3 or stronger digests.
	PolicyStrict
	// PolicyPQ requires post-quantum OpenPGP signatures (ML-DSA or SLH-DSA) for
	// both the signing subkey and primary identity key.
	PolicyPQ
)

func (p CryptoPolicy) String() string {
	switch p {
	case PolicyStrict:
		return "strict"
	case PolicyPQ:
		return "pq"
	default:
		return "standard"
	}
}

// ParseCryptoPolicy parses a CLI or manifest crypto policy ("standard",
// "strict", or "pq"). Empty string defaults to PolicyStandard.
func ParseCryptoPolicy(s string) (CryptoPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "standard", "default":
		return PolicyStandard, nil
	case "strict", "cnsa", "high":
		return PolicyStrict, nil
	case "pq", "pqc", "post-quantum":
		return PolicyPQ, nil
	default:
		return PolicyStandard, fmt.Errorf("unknown crypto policy %q (expected \"standard\", \"strict\", or \"pq\")", s)
	}
}

// IsPostQuantumAlgorithm reports whether alg names a post-quantum OpenPGP
// signature algorithm.
func IsPostQuantumAlgorithm(alg string) bool {
	switch normalizeAlg(alg) {
	case "mldsa65-ed25519", "mldsa87-ed448",
		"slhdsa-shake-128s", "slhdsa-shake-128f", "slhdsa-shake-256s":
		return true
	default:
		return false
	}
}

// SatisfiesStrictKeyAlgorithm reports whether alg meets the "strict" key floor
// (RSA >= 3072, ECDSA P-384/P-521 or Brainpool P-384/P-512, Ed448, or PQC).
func SatisfiesStrictKeyAlgorithm(alg string) bool {
	a := normalizeAlg(alg)
	if IsPostQuantumAlgorithm(a) {
		return true
	}
	switch a {
	case "ecdsa-p384", "ecdsa-p521", "ecdsa-brainpool-p384", "ecdsa-brainpool-p512", "ed448":
		return true
	}
	if rest, ok := strings.CutPrefix(a, "rsa-"); ok {
		bits, err := strconv.Atoi(rest)
		return err == nil && bits >= 3072
	}
	return false
}

// IsStrongHash reports whether hash names an approved modern digest (SHA-2 >=
// 256 bits or SHA-3 >= 256 bits).
func IsStrongHash(hash string) bool {
	switch normalizeAlg(hash) {
	case "sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512":
		return true
	default:
		return false
	}
}

// EnforceCryptoPolicy evaluates a signed verification result against policy.
// It never promotes non-signed tiers, and on policy refusal it sets Tier to
// TierUnverified with an explicit explanation.
func EnforceCryptoPolicy(r Result, policy CryptoPolicy) Result {
	if r.Tier != TierSigned {
		return r
	}

	sigAlg := normalizeAlg(r.SignatureAlgorithm)
	primaryAlg := normalizeAlg(r.PrimaryAlgorithm)
	if primaryAlg == "" {
		primaryAlg = sigAlg
	}
	hashAlg := normalizeAlg(r.HashAlgorithm)

	switch policy {
	case PolicyStandard:
		if sigAlg != "" && (!SatisfiesStrictKeyAlgorithm(sigAlg) || !SatisfiesStrictKeyAlgorithm(primaryAlg)) {
			r.CryptoAdvisory = "classical 256-bit ECC or RSA < 3072; pass --crypto-policy strict to require RSA >= 3072, P-384/Ed448, or post-quantum"
		}
		return r

	case PolicyStrict:
		if !SatisfiesStrictKeyAlgorithm(sigAlg) || !SatisfiesStrictKeyAlgorithm(primaryAlg) {
			r.Tier = TierUnverified
			r.CryptoAdvisory = ""
			r.Reason = fmt.Sprintf("signature key algorithm %s does not satisfy --crypto-policy strict (requires RSA >= 3072, P-384/Ed448, or post-quantum)", describeAlgPair(sigAlg, primaryAlg))
			return r
		}
		if !IsStrongHash(hashAlg) {
			r.Tier = TierUnverified
			r.CryptoAdvisory = ""
			r.Reason = fmt.Sprintf("signature hash %q does not satisfy --crypto-policy strict", hashAlg)
			return r
		}
		return r

	case PolicyPQ:
		if !IsPostQuantumAlgorithm(sigAlg) || !IsPostQuantumAlgorithm(primaryAlg) {
			r.Tier = TierUnverified
			r.CryptoAdvisory = ""
			r.Reason = fmt.Sprintf("signature key algorithm %s does not satisfy --crypto-policy pq (requires ML-DSA or SLH-DSA)", describeAlgPair(sigAlg, primaryAlg))
			return r
		}
		if !IsStrongHash(hashAlg) {
			r.Tier = TierUnverified
			r.CryptoAdvisory = ""
			r.Reason = fmt.Sprintf("signature hash %q does not satisfy --crypto-policy pq", hashAlg)
			return r
		}
		return r

	default:
		return r
	}
}

func normalizeAlg(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func describeAlgPair(sigAlg, primaryAlg string) string {
	if sigAlg == "" {
		return "unknown"
	}
	if primaryAlg != "" && primaryAlg != sigAlg {
		return fmt.Sprintf("%q (primary %q)", sigAlg, primaryAlg)
	}
	return fmt.Sprintf("%q", sigAlg)
}

// EnforcePolicyMinTier applies the minimum tier, raising it to TierSigned when
// policy is strict or pq and the caller did not set a minimum tier explicitly:
// asking for a strict signature policy and passing on a hash alone would be
// surprising. An explicit minimum (for example --min-tier pinned) is honored.
func EnforcePolicyMinTier(r Result, min Tier, minExplicit bool, p CryptoPolicy) Result {
	if minExplicit || p == PolicyStandard || min >= TierSigned {
		return EnforceMinTier(r, min)
	}
	if r.Tier.OK() && r.Tier < TierSigned {
		prev := r.Tier
		r.Tier = TierUnverified
		r.Reason = fmt.Sprintf("crypto policy %s requires a signed result, but only %s was achieved", p, prev)
		return r
	}
	return EnforceMinTier(r, min)
}
