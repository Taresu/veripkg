package verify

import (
	"strings"
	"testing"

	"github.com/Taresu/veripkg/internal/sumsfile"
)

const (
	hashA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	hashB = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func TestPinnedHash(t *testing.T) {
	tests := []struct {
		name     string
		actual   string
		expected string
		want     Tier
	}{
		{"match", hashA, hashA, TierPinnedHash},
		{"match uppercase pin", hashA, "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", TierPinnedHash},
		{"mismatch", hashA, hashB, TierUnverified},
		{"empty pin refuses", hashA, "", TierUnverified},
		{"invalid short pin refuses", hashA, "abcd1234", TierUnverified},
		{"invalid non-hex pin refuses", hashA, "zzzz" + hashA[4:], TierUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := PinnedHash("f", tt.actual, tt.expected)
			if r.Tier != tt.want {
				t.Fatalf("Tier = %v (%s), want %v — %s", r.Tier, r.Tier, tt.want, r.Reason)
			}
		})
	}
}

func TestSignedSums(t *testing.T) {
	sums := sumsfile.Sums{"file.deb": hashA}

	tests := []struct {
		name   string
		file   string
		actual string
		keyFpr string
		want   Tier
	}{
		{"signed match", "file.deb", hashA, "ABCD1234", TierSigned},
		{"no trusted key refuses", "file.deb", hashA, "", TierUnverified},
		{"whitespace key refuses", "file.deb", hashA, "   ", TierUnverified},
		{"name not in sums", "other.deb", hashA, "ABCD1234", TierUnverified},
		{"hash mismatch", "file.deb", hashB, "ABCD1234", TierUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := SignedSums("f", tt.file, tt.actual, sums, tt.keyFpr)
			if r.Tier != tt.want {
				t.Fatalf("Tier = %v (%s), want %v — %s", r.Tier, r.Tier, tt.want, r.Reason)
			}
			if tt.want == TierSigned && r.KeyFingerprint == "" {
				t.Error("expected key fingerprint recorded on signed result")
			}
		})
	}
}

func TestTierProperties(t *testing.T) {
	if !TierSigned.OK() || !TierPinnedHash.OK() {
		t.Error("verified tiers must report OK")
	}
	if TierUnverified.OK() {
		t.Error("unverified must not report OK")
	}
	if TierSigned <= TierPinnedHash || TierPinnedHash <= TierUnverified {
		t.Error("tier ordering wrong")
	}
}

func TestParseTier(t *testing.T) {
	tests := []struct {
		in      string
		want    Tier
		wantErr bool
	}{
		{"", TierPinnedHash, false},
		{"pinned", TierPinnedHash, false},
		{"pinned-hash", TierPinnedHash, false},
		{"VERIFIED (pinned hash)", TierPinnedHash, false},
		{"signed", TierSigned, false},
		{"VERIFIED (signed)", TierSigned, false},
		{"unverified", TierUnverified, true},
		{"bogus", TierUnverified, true},
	}
	for _, tt := range tests {
		got, err := ParseTier(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseTier(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && got != tt.want {
			t.Errorf("ParseTier(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestEnforceMinTier(t *testing.T) {
	pinned := PinnedHash("f", hashA, hashA)
	if got := EnforceMinTier(pinned, TierPinnedHash); got.Tier != TierPinnedHash {
		t.Fatalf("expected TierPinnedHash when min is pinned, got %v", got.Tier)
	}
	if got := EnforceMinTier(pinned, TierSigned); got.Tier != TierUnverified {
		t.Fatalf("expected TierUnverified when min is signed, got %v", got.Tier)
	}
	signed := SignedSums("f", "file.deb", hashA, sumsfile.Sums{"file.deb": hashA}, "ABCD1234")
	if got := EnforceMinTier(signed, TierSigned); got.Tier != TierSigned {
		t.Fatalf("expected TierSigned to pass min TierSigned, got %v", got.Tier)
	}
}

func TestParseCryptoPolicy(t *testing.T) {
	tests := []struct {
		in      string
		want    CryptoPolicy
		wantErr bool
	}{
		{"", PolicyStandard, false},
		{"standard", PolicyStandard, false},
		{"STANDARD", PolicyStandard, false},
		{"strict", PolicyStrict, false},
		{"pq", PolicyPQ, false},
		{"post-quantum", PolicyPQ, false},
		{"weak", PolicyStandard, true},
	}
	for _, tt := range tests {
		got, err := ParseCryptoPolicy(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseCryptoPolicy(%q) err=%v, wantErr=%v", tt.in, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && got != tt.want {
			t.Errorf("ParseCryptoPolicy(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestEnforceCryptoPolicy(t *testing.T) {
	baseSigned := func(sigAlg, primaryAlg, hashAlg string, pq bool) Result {
		r := SignedSums("f", "file.deb", hashA, sumsfile.Sums{"file.deb": hashA}, "ABCD1234")
		r.SignatureAlgorithm = sigAlg
		r.PrimaryAlgorithm = primaryAlg
		r.HashAlgorithm = hashAlg
		r.PostQuantum = pq
		return r
	}

	tests := []struct {
		name         string
		in           Result
		policy       CryptoPolicy
		wantTier     Tier
		wantAdvisory bool
	}{
		{"standard ecdsa-p256 advisory", baseSigned("ecdsa-p256", "", "sha256", false), PolicyStandard, TierSigned, true},
		{"standard ed25519 advisory", baseSigned("ed25519", "", "sha256", false), PolicyStandard, TierSigned, true},
		{"standard rsa-2048 advisory", baseSigned("rsa-2048", "", "sha256", false), PolicyStandard, TierSigned, true},
		{"standard ecdsa-p384 clean", baseSigned("ecdsa-p384", "", "sha384", false), PolicyStandard, TierSigned, false},
		{"standard rsa-3072 clean", baseSigned("rsa-3072", "", "sha256", false), PolicyStandard, TierSigned, false},
		{"standard mldsa clean", baseSigned("mldsa65-ed25519", "", "sha256", true), PolicyStandard, TierSigned, false},

		{"strict rejects p256", baseSigned("ecdsa-p256", "", "sha256", false), PolicyStrict, TierUnverified, false},
		{"strict rejects ed25519", baseSigned("ed25519", "", "sha256", false), PolicyStrict, TierUnverified, false},
		{"strict rejects rsa-2048", baseSigned("rsa-2048", "", "sha256", false), PolicyStrict, TierUnverified, false},
		{"strict rejects weak primary", baseSigned("rsa-4096", "ed25519", "sha256", false), PolicyStrict, TierUnverified, false},
		{"strict rejects weak subkey", baseSigned("ecdsa-p256", "rsa-4096", "sha256", false), PolicyStrict, TierUnverified, false},
		{"strict rejects sha1", baseSigned("rsa-4096", "", "sha1", false), PolicyStrict, TierUnverified, false},
		{"strict rejects sha224", baseSigned("rsa-4096", "", "sha224", false), PolicyStrict, TierUnverified, false},
		{"strict allows rsa-3072", baseSigned("rsa-3072", "", "sha256", false), PolicyStrict, TierSigned, false},
		{"strict allows ecdsa-p384", baseSigned("ecdsa-p384", "", "sha384", false), PolicyStrict, TierSigned, false},
		{"strict allows ed448", baseSigned("ed448", "", "sha512", false), PolicyStrict, TierSigned, false},
		{"strict allows mldsa", baseSigned("mldsa65-ed25519", "", "sha3-256", true), PolicyStrict, TierSigned, false},

		{"pq rejects rsa-4096", baseSigned("rsa-4096", "", "sha256", false), PolicyPQ, TierUnverified, false},
		{"pq rejects ecdsa-p384", baseSigned("ecdsa-p384", "", "sha384", false), PolicyPQ, TierUnverified, false},
		{"pq rejects ed448", baseSigned("ed448", "", "sha512", false), PolicyPQ, TierUnverified, false},
		{"pq rejects hybrid primary", baseSigned("mldsa65-ed25519", "rsa-4096", "sha256", false), PolicyPQ, TierUnverified, false},
		{"pq allows mldsa65-ed25519", baseSigned("mldsa65-ed25519", "", "sha256", true), PolicyPQ, TierSigned, false},
		{"pq allows slhdsa-shake-128f", baseSigned("slhdsa-shake-128f", "", "sha256", true), PolicyPQ, TierSigned, false},

		{"never promotes pinned hash", PinnedHash("f", hashA, hashA), PolicyPQ, TierPinnedHash, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EnforceCryptoPolicy(tt.in, tt.policy)
			if got.Tier != tt.wantTier {
				t.Fatalf("Tier = %v, want %v (reason: %s)", got.Tier, tt.wantTier, got.Reason)
			}
			if tt.wantAdvisory && got.CryptoAdvisory == "" {
				t.Errorf("expected non-empty CryptoAdvisory")
			}
			if !tt.wantAdvisory && got.CryptoAdvisory != "" {
				t.Errorf("expected empty CryptoAdvisory, got %q", got.CryptoAdvisory)
			}
		})
	}
}

func TestEnforcePolicyMinTier(t *testing.T) {
	pinned := Result{Tier: TierPinnedHash}
	signed := Result{Tier: TierSigned}
	refused := Result{Tier: TierUnverified, Reason: "original"}
	cases := []struct {
		name     string
		r        Result
		min      Tier
		explicit bool
		policy   CryptoPolicy
		want     Tier
	}{
		{"standard keeps pinned", pinned, TierPinnedHash, false, PolicyStandard, TierPinnedHash},
		{"strict refuses implicit pinned", pinned, TierPinnedHash, false, PolicyStrict, TierUnverified},
		{"pq refuses implicit pinned", pinned, TierPinnedHash, false, PolicyPQ, TierUnverified},
		{"strict honors explicit pinned", pinned, TierPinnedHash, true, PolicyStrict, TierPinnedHash},
		{"pq honors explicit pinned", pinned, TierPinnedHash, true, PolicyPQ, TierPinnedHash},
		{"explicit signed still refuses pinned", pinned, TierSigned, true, PolicyStandard, TierUnverified},
		{"strict keeps signed", signed, TierPinnedHash, false, PolicyStrict, TierSigned},
		{"refusal never promoted", refused, TierPinnedHash, true, PolicyStrict, TierUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EnforcePolicyMinTier(tc.r, tc.min, tc.explicit, tc.policy)
			if got.Tier != tc.want {
				t.Fatalf("tier = %v, want %v (reason %q)", got.Tier, tc.want, got.Reason)
			}
		})
	}
	got := EnforcePolicyMinTier(pinned, TierPinnedHash, false, PolicyStrict)
	if !strings.Contains(got.Reason, "crypto policy strict requires a signed result") {
		t.Fatalf("unexpected reason: %q", got.Reason)
	}
}
