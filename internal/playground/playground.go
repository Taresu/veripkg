// Package playground implements a self-contained, in-memory verification engine
// and cryptographic fixture generator for the interactive WebAssembly playground.
// It delegates all trust decisions and cryptographic checks directly to
// internal/verify, internal/pgp, and internal/sumsfile.
package playground

import (
	"bytes"
	"crypto"
	_ "crypto/sha1" // used strictly to generate the weak-SHA1 demonstration fixture
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/Taresu/veripkg/internal/pgp"
	"github.com/Taresu/veripkg/internal/sumsfile"
	"github.com/Taresu/veripkg/internal/verify"
)

// Preset describes an interactive scenario loaded into the playground UI.
type Preset struct {
	ID               string `json:"id"`
	Label            string `json:"label"`
	Summary          string `json:"summary"`
	FileName         string `json:"file_name"`
	FileContent      string `json:"file_content"`
	SumsText         string `json:"sums_text"`
	SigText          string `json:"sig_text"`
	PublicKeyArmored string `json:"public_key_armored"`
	TrustKey         bool   `json:"trust_key"`
	PinnedHash       string `json:"pinned_hash"`
	MinTier          string `json:"min_tier"`
	CryptoPolicy     string `json:"crypto_policy"`
	ExpectedNote     string `json:"expected_note"`
}

// VerifyRequest holds the inputs submitted from the interactive playground.
type VerifyRequest struct {
	FileName         string `json:"file_name"`
	FileBytes        []byte `json:"-"`
	FileText         string `json:"file_text,omitempty"`
	SumsText         string `json:"sums_text"`
	SigText          string `json:"sig_text"`
	PublicKeyArmored string `json:"public_key_armored"`
	TrustKey         bool   `json:"trust_key"`
	RequiredKey      string `json:"required_key"`
	PinnedHash       string `json:"pinned_hash"`
	MinTier          string `json:"min_tier"`
	MinTierSet       bool   `json:"min_tier_set"` // --min-tier given explicitly (the CLI honors explicit "pinned")
	CryptoPolicy     string `json:"crypto_policy"`
}

// ResultJSON mirrors the CLI's `--json` output shape.
type ResultJSON struct {
	Tier               string `json:"tier"`
	OK                 bool   `json:"ok"`
	File               string `json:"file"`
	ActualHash         string `json:"actual_hash,omitempty"`
	ExpectedHash       string `json:"expected_hash,omitempty"`
	KeyFingerprint     string `json:"key_fingerprint,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	PrimaryAlgorithm   string `json:"primary_algorithm,omitempty"`
	HashAlgorithm      string `json:"hash_algorithm,omitempty"`
	PostQuantum        bool   `json:"post_quantum,omitempty"`
	CryptoAdvisory     string `json:"crypto_advisory,omitempty"`
	Warning            string `json:"warning,omitempty"`
	Reason             string `json:"reason"`
}

// KeySummary describes the inspected public key in the playground editor.
type KeySummary struct {
	Fingerprint string   `json:"fingerprint"`
	Algorithm   string   `json:"algorithm"`
	PostQuantum bool     `json:"post_quantum"`
	UserIDs     []string `json:"user_ids,omitempty"`
	Revoked     bool     `json:"revoked"`
	Expired     bool     `json:"expired"`
}

// VerifyResponse contains the exit code, CLI command preview, and structured result.
type VerifyResponse struct {
	ExitCode int           `json:"exit_code"`
	Command  string        `json:"command"`
	Report   ResultJSON    `json:"result"`
	KeyInfo  *KeySummary   `json:"key_info,omitempty"`
	Error    string        `json:"error,omitempty"`
	Result   verify.Result `json:"-"`
}

// GeneratePresets builds 6 real OpenPGP and out-of-band attack scenarios at runtime.
func GeneratePresets() ([]Preset, error) {
	p384, err := buildSignedPreset(presetSpec{
		id:           "signed-p384",
		label:        "Signed (P-384)",
		summary:      "ECDSA P-384 + SHA-384 verified against a trusted key under strict policy.",
		fileName:     "release-v1.4.0-linux-amd64.tar.gz",
		fileContent:  "#!/bin/sh\necho 'veripkg demo payload v1.4.0 (P-384 verified)'\n",
		signerName:   "Upstream Release Signing",
		signerEmail:  "release@example.invalid",
		cfg:          &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, DefaultHash: crypto.SHA384},
		trustKey:     true,
		minTier:      "signed",
		cryptoPolicy: "strict",
		expectedNote: "Achieves VERIFIED (signed) under --crypto-policy strict. Try tampering 1 byte of the artifact or untrusting the key.",
	})
	if err != nil {
		return nil, err
	}

	ed, err := buildSignedPreset(presetSpec{
		id:           "ed25519-advisory",
		label:        "Ed25519 advisory",
		summary:      "Ed25519 passes standard with a non-blocking advisory, and refuses strict without falling back to --hash.",
		fileName:     "tool-2.1.0-linux-amd64.tar.gz",
		fileContent:  "#!/bin/sh\necho 'veripkg demo payload v2.1.0 (Ed25519)'\n",
		signerName:   "Ed25519 Project Signing",
		signerEmail:  "ed25519@example.invalid",
		cfg:          &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, DefaultHash: crypto.SHA256},
		trustKey:     true,
		includePin:   true,
		minTier:      "signed",
		cryptoPolicy: "standard",
		expectedNote: "Passes standard with an advisory note. Switch --crypto-policy to strict: it refuses (exit 2) instead of silently downgrading to --hash.",
	})
	if err != nil {
		return nil, err
	}

	pq, err := buildSignedPreset(presetSpec{
		id:           "pq-mldsa",
		label:        "Post-Quantum (ML-DSA v6)",
		summary:      "RFC 9580 v6 hybrid post-quantum key (ML-DSA-65 + Ed25519, 64-hex fingerprint) verified under --crypto-policy pq.",
		fileName:     "pq-bootstrap-1.0.0.tar.gz",
		fileContent:  "#!/bin/sh\necho 'veripkg post-quantum RFC 9580 v6 payload'\n",
		signerName:   "PQ Release Authority",
		signerEmail:  "pqc@example.invalid",
		cfg:          &packet.Config{Algorithm: packet.PubKeyAlgoMldsa65Ed25519, V6Keys: true, DefaultHash: crypto.SHA256},
		trustKey:     true,
		minTier:      "signed",
		cryptoPolicy: "pq",
		expectedNote: "Verifies a real 64-hex RFC 9580 v6 ML-DSA-65+Ed25519 signature natively in the browser via Go WebAssembly.",
	})
	if err != nil {
		return nil, err
	}

	sha1Preset, err := buildWeakSHA1Preset()
	if err != nil {
		return nil, err
	}

	revokedPreset, err := buildRevokedPreset()
	if err != nil {
		return nil, err
	}

	samePageContent := "#!/bin/sh\necho 'curl | bash installer downloaded with only a same-page SHA256SUMS'\n"
	samePageHash := sha256Hex([]byte(samePageContent))
	samePage := Preset{
		ID:               "same-page",
		Label:            "Same-page attack",
		Summary:          "Unsigned SHA256SUMS published alongside the download proves nothing against mirror/page tampering.",
		FileName:         "install.sh",
		FileContent:      samePageContent,
		SumsText:         samePageHash + "  install.sh\n",
		SigText:          "",
		PublicKeyArmored: "",
		TrustKey:         false,
		PinnedHash:       "",
		MinTier:          "pinned",
		CryptoPolicy:     "standard",
		ExpectedNote:     "Refused (UNVERIFIED, exit 2): --sums without a detached .asc signature provides zero independent trust.",
	}

	return []Preset{p384, ed, pq, sha1Preset, revokedPreset, samePage}, nil
}

// Verify runs the pure-Go veripkg verification flow on an in-memory playground request.
func Verify(req VerifyRequest) VerifyResponse {
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = "artifact.bin"
	} else {
		fileName = filepath.Base(fileName)
	}

	payload := req.FileBytes
	if len(payload) == 0 && req.FileText != "" {
		payload = []byte(req.FileText)
	}
	actual := sha256Hex(payload)

	resp := VerifyResponse{
		Command: buildCommandPreview(req, fileName),
	}

	if strings.TrimSpace(req.PublicKeyArmored) != "" {
		if infos, err := InspectKey(req.PublicKeyArmored); err == nil && len(infos) > 0 {
			resp.KeyInfo = &infos[0]
		}
	}

	minTier, err := verify.ParseTier(req.MinTier)
	if err != nil {
		return operationalError(resp, fileName, actual, err)
	}
	policy, err := verify.ParseCryptoPolicy(req.CryptoPolicy)
	if err != nil {
		return operationalError(resp, fileName, actual, err)
	}
	// Match the CLI: `--min-tier pinned` counts as explicit only when the caller
	// says so (the CLI uses flagWasSet), so strict/pq plus an explicit pinned
	// tier accepts a hash-only result in both the CLI and the Live Verifier.
	minTierSet := req.MinTierSet || minTier != verify.TierPinnedHash

	var reqFpr string
	if strings.TrimSpace(req.RequiredKey) != "" {
		reqFpr, err = pgp.ValidateFingerprint(req.RequiredKey)
		if err != nil {
			return operationalError(resp, fileName, actual, err)
		}
	}

	hasSums := strings.TrimSpace(req.SumsText) != ""
	hasSig := strings.TrimSpace(req.SigText) != ""
	hasSigned := hasSums && hasSig
	hasPin := strings.TrimSpace(req.PinnedHash) != ""
	hasHalfSigned := hasSums != hasSig

	var r verify.Result
	switch {
	case !hasSigned && !hasPin:
		reason := "no trusted source given; pass --sums with --sig, or --hash"
		if hasHalfSigned {
			reason = verify.IncompleteSignedHint
		}
		r = verify.Result{
			Tier:       verify.TierUnverified,
			File:       fileName,
			ActualHash: actual,
			Reason:     reason,
		}
	case hasSigned:
		r, err = verifySigned(req, fileName, actual, reqFpr, policy, hasPin)
		if err != nil {
			return operationalError(resp, fileName, actual, err)
		}
		r = verify.EnforcePolicyMinTier(r, minTier, minTierSet, policy)
	default:
		r = verify.PinnedHash(fileName, actual, req.PinnedHash)
		if hasHalfSigned {
			r.Warning = verify.IncompleteSignedHint + "; verified against --hash only"
		}
		r = verify.EnforcePolicyMinTier(r, minTier, minTierSet, policy)
	}

	resp.Result = r
	resp.Report = toResultJSON(r)
	if r.Tier.OK() {
		resp.ExitCode = 0
	} else {
		resp.ExitCode = 2
	}
	return resp
}

// InspectKey parses ASCII-armored or binary OpenPGP keys and returns metadata + validity.
func InspectKey(armored string) ([]KeySummary, error) {
	if strings.TrimSpace(armored) == "" {
		return nil, fmt.Errorf("empty public key input")
	}
	infos, err := pgp.InspectKeys([]byte(armored))
	if err != nil {
		return nil, err
	}
	out := make([]KeySummary, 0, len(infos))
	for _, info := range infos {
		out = append(out, KeySummary{
			Fingerprint: info.Fingerprint,
			Algorithm:   info.Algorithm,
			PostQuantum: info.PostQuantum,
			UserIDs:     info.UserIDs,
			Revoked:     info.Revoked,
			Expired:     info.Expired,
		})
	}
	return out, nil
}

func verifySigned(req VerifyRequest, fileName, actual, reqFpr string, policy verify.CryptoPolicy, hasPin bool) (verify.Result, error) {
	base := verify.Result{File: fileName, ActualHash: actual}
	if !req.TrustKey || strings.TrimSpace(req.PublicKeyArmored) == "" {
		base.Tier = verify.TierUnverified
		base.Reason = "no trusted keys; enable 'trust-key' to trust the signer's key first"
		return base, nil
	}

	keyring, err := pgp.ReadKeys([]byte(req.PublicKeyArmored))
	if err != nil || len(keyring) == 0 {
		base.Tier = verify.TierUnverified
		base.Reason = "trusted public key is invalid or unreadable"
		return base, nil
	}

	sigInfo, err := pgp.VerifyDetachedInfo(keyring, []byte(req.SumsText), []byte(req.SigText))
	if err != nil {
		base.Tier = verify.TierUnverified
		base.Reason = pgp.ClassifyVerifyError(err)
		return base, nil
	}

	primaryAlg := ""
	if sigInfo.PrimaryAlgorithm != sigInfo.Algorithm {
		primaryAlg = sigInfo.PrimaryAlgorithm
	}
	if reqFpr != "" && sigInfo.Fingerprint != reqFpr {
		base.Tier = verify.TierUnverified
		base.KeyFingerprint = sigInfo.Fingerprint
		base.SignatureAlgorithm = sigInfo.Algorithm
		base.PrimaryAlgorithm = primaryAlg
		base.HashAlgorithm = sigInfo.HashAlgorithm
		base.PostQuantum = sigInfo.PostQuantum
		base.Reason = fmt.Sprintf("sums signed by primary key %s, but --key required %s (pass the signer primary-key fingerprint, not a subkey)", sigInfo.Fingerprint, reqFpr)
		return base, nil
	}

	sums, err := sumsfile.Parse(strings.NewReader(req.SumsText))
	if err != nil {
		return verify.Result{}, fmt.Errorf("parsing sums: %w", err)
	}

	r := verify.SignedSums(fileName, fileName, actual, sums, sigInfo.Fingerprint)
	r.SignatureAlgorithm = sigInfo.Algorithm
	r.PrimaryAlgorithm = primaryAlg
	r.HashAlgorithm = sigInfo.HashAlgorithm
	r.PostQuantum = sigInfo.PostQuantum
	r = verify.EnforceCryptoPolicy(r, policy)
	if !r.Tier.OK() {
		return r, nil
	}

	if hasPin {
		pinRes := verify.PinnedHash(fileName, actual, req.PinnedHash)
		if !pinRes.Tier.OK() {
			return verify.Result{
				Tier:               verify.TierUnverified,
				File:               fileName,
				ActualHash:         actual,
				ExpectedHash:       pinRes.ExpectedHash,
				KeyFingerprint:     r.KeyFingerprint,
				SignatureAlgorithm: r.SignatureAlgorithm,
				PrimaryAlgorithm:   r.PrimaryAlgorithm,
				HashAlgorithm:      r.HashAlgorithm,
				PostQuantum:        r.PostQuantum,
				Reason:             fmt.Sprintf("matched signed sums, but pinned hash check failed: %s", pinRes.Reason),
			}, nil
		}
	}
	return r, nil
}

func operationalError(resp VerifyResponse, fileName, actual string, err error) VerifyResponse {
	resp.ExitCode = 1
	resp.Error = err.Error()
	resp.Result = verify.Result{
		Tier:       verify.TierUnverified,
		File:       fileName,
		ActualHash: actual,
		Reason:     err.Error(),
	}
	resp.Report = toResultJSON(resp.Result)
	return resp
}

func toResultJSON(r verify.Result) ResultJSON {
	return ResultJSON{
		Tier:               r.Tier.String(),
		OK:                 r.Tier.OK(),
		File:               r.File,
		ActualHash:         r.ActualHash,
		ExpectedHash:       r.ExpectedHash,
		KeyFingerprint:     r.KeyFingerprint,
		SignatureAlgorithm: r.SignatureAlgorithm,
		PrimaryAlgorithm:   r.PrimaryAlgorithm,
		HashAlgorithm:      r.HashAlgorithm,
		PostQuantum:        r.PostQuantum,
		CryptoAdvisory:     r.CryptoAdvisory,
		Warning:            r.Warning,
		Reason:             r.Reason,
	}
}

func buildCommandPreview(req VerifyRequest, fileName string) string {
	parts := []string{"veripkg verify", fileName}
	if t := strings.TrimSpace(req.MinTier); t != "" && (t != "pinned" || req.MinTierSet) {
		parts = append(parts, "--min-tier", t)
	}
	if p := strings.TrimSpace(req.CryptoPolicy); p != "" && p != "standard" {
		parts = append(parts, "--crypto-policy", p)
	}
	if fpr := strings.TrimSpace(req.RequiredKey); fpr != "" {
		parts = append(parts, "--key", fpr)
	}
	if strings.TrimSpace(req.SumsText) != "" {
		parts = append(parts, "--sums SHA256SUMS")
	}
	if strings.TrimSpace(req.SigText) != "" {
		parts = append(parts, "--sig SHA256SUMS.asc")
	}
	if pin := strings.TrimSpace(req.PinnedHash); pin != "" {
		if len(pin) > 16 {
			pin = pin[:16] + "..."
		}
		parts = append(parts, "--hash", pin)
	}
	return strings.Join(parts, " ")
}

type presetSpec struct {
	id           string
	label        string
	summary      string
	fileName     string
	fileContent  string
	signerName   string
	signerEmail  string
	cfg          *packet.Config
	trustKey     bool
	includePin   bool
	minTier      string
	cryptoPolicy string
	expectedNote string
}

func buildSignedPreset(spec presetSpec) (Preset, error) {
	e, err := openpgp.NewEntity(spec.signerName, "", spec.signerEmail, spec.cfg)
	if err != nil {
		return Preset{}, fmt.Errorf("preset %s keygen: %w", spec.id, err)
	}
	hash := sha256Hex([]byte(spec.fileContent))
	sums := hash + "  " + spec.fileName + "\n"

	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, []*openpgp.Entity{e}, strings.NewReader(sums), &openpgp.SignParams{Config: spec.cfg}); err != nil {
		return Preset{}, fmt.Errorf("preset %s sign: %w", spec.id, err)
	}
	keyArmored, err := serializePublicKey(e)
	if err != nil {
		return Preset{}, fmt.Errorf("preset %s export: %w", spec.id, err)
	}

	pin := ""
	if spec.includePin {
		pin = hash
	}
	return Preset{
		ID:               spec.id,
		Label:            spec.label,
		Summary:          spec.summary,
		FileName:         spec.fileName,
		FileContent:      spec.fileContent,
		SumsText:         sums,
		SigText:          sigBuf.String(),
		PublicKeyArmored: keyArmored,
		TrustKey:         spec.trustKey,
		PinnedHash:       pin,
		MinTier:          spec.minTier,
		CryptoPolicy:     spec.cryptoPolicy,
		ExpectedNote:     spec.expectedNote,
	}, nil
}

func buildWeakSHA1Preset() (Preset, error) {
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, DefaultHash: crypto.SHA384}
	e, err := openpgp.NewEntity("Legacy SHA-1 Signer", "", "legacy-sha1@example.invalid", cfg)
	if err != nil {
		return Preset{}, err
	}

	content := "#!/bin/sh\necho 'artifact whose SHA256SUMS was signed with SHA-1'\n"
	hash := sha256Hex([]byte(content))
	fileName := "legacy-app-0.9.tar.gz"
	sums := hash + "  " + fileName + "\n"

	keyID := e.PrimaryKey.KeyId
	sig := &packet.Signature{
		CreationTime: time.Now().Truncate(time.Second),
		SigType:      packet.SigTypeBinary,
		PubKeyAlgo:   e.PrimaryKey.PubKeyAlgo,
		Hash:         crypto.SHA1,
		IssuerKeyId:  &keyID,
	}
	h := crypto.SHA1.New()
	_, _ = h.Write([]byte(sums))
	if err := sig.Sign(h, e.PrivateKey, &packet.Config{NonDeterministicSignaturesViaNotation: packet.BoolPointer(false)}); err != nil {
		return Preset{}, err
	}

	var rawSig bytes.Buffer
	if err := sig.Serialize(&rawSig); err != nil {
		return Preset{}, err
	}
	var armoredSig bytes.Buffer
	aw, err := armor.Encode(&armoredSig, openpgp.SignatureType, nil)
	if err != nil {
		return Preset{}, err
	}
	if _, err := aw.Write(rawSig.Bytes()); err != nil {
		_ = aw.Close()
		return Preset{}, err
	}
	if err := aw.Close(); err != nil {
		return Preset{}, err
	}

	keyArmored, err := serializePublicKey(e)
	if err != nil {
		return Preset{}, err
	}

	return Preset{
		ID:               "weak-sha1",
		Label:            "Weak hash (SHA-1)",
		Summary:          "Detached OpenPGP signature using a SHA-1 digest, rejected unconditionally by openpgp/v2.",
		FileName:         fileName,
		FileContent:      content,
		SumsText:         sums,
		SigText:          armoredSig.String(),
		PublicKeyArmored: keyArmored,
		TrustKey:         true,
		PinnedHash:       "",
		MinTier:          "signed",
		CryptoPolicy:     "standard",
		ExpectedNote:     "Rejected (UNVERIFIED, exit 2): veripkg rejects SHA-1, MD5, RIPEMD-160, RSA < 2048, DSA, ElGamal, and secp256k1 unconditionally.",
	}, nil
}

func buildRevokedPreset() (Preset, error) {
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, DefaultHash: crypto.SHA384}
	e, err := openpgp.NewEntity("Compromised Vendor Key", "", "revoked@example.invalid", cfg)
	if err != nil {
		return Preset{}, err
	}

	content := "#!/bin/sh\necho 'binary signed before key compromise'\n"
	hash := sha256Hex([]byte(content))
	fileName := "vendor-cli-1.1.0.tar.gz"
	sums := hash + "  " + fileName + "\n"

	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, []*openpgp.Entity{e}, strings.NewReader(sums), &openpgp.SignParams{Config: cfg}); err != nil {
		return Preset{}, err
	}
	if err := e.Revoke(packet.KeyCompromised, "key compromised in playground", nil); err != nil {
		return Preset{}, err
	}
	keyArmored, err := serializePublicKey(e)
	if err != nil {
		return Preset{}, err
	}

	return Preset{
		ID:               "revoked-key",
		Label:            "Revoked key",
		Summary:          "Key signed SHA256SUMS legitimately before being revoked; matching --hash is also supplied.",
		FileName:         fileName,
		FileContent:      content,
		SumsText:         sums,
		SigText:          sigBuf.String(),
		PublicKeyArmored: keyArmored,
		TrustKey:         true,
		PinnedHash:       hash,
		MinTier:          "pinned",
		CryptoPolicy:     "standard",
		ExpectedNote:     "No silent downgrade: even with --min-tier pinned and a matching --hash, a revoked signing key triggers immediate refusal (exit 2).",
	}, nil
}

func serializePublicKey(e *openpgp.Entity) (string, error) {
	var buf bytes.Buffer
	aw, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", err
	}
	if err := e.Serialize(aw); err != nil {
		_ = aw.Close()
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
