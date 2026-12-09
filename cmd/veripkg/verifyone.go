package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Taresu/veripkg/internal/fetcher"
	"github.com/Taresu/veripkg/internal/hasher"
	"github.com/Taresu/veripkg/internal/keystore"
	"github.com/Taresu/veripkg/internal/pgp"
	"github.com/Taresu/veripkg/internal/sumsfile"
	"github.com/Taresu/veripkg/internal/verify"
)

// verifyInput fully describes one verification attempt.
type verifyInput struct {
	file         string              // local path or file:// URL of the artifact
	name         string              // name to look up in sums; defaults to base(file)
	sumsRef      string              // URL/path to SHA256SUMS
	sigRef       string              // URL/path to detached signature over the sums
	keyReq       string              // required signing-key full fingerprint (optional)
	hash         string              // pinned expected hash (optional)
	minTier      verify.Tier         // minimum acceptable trust tier
	cryptoPolicy verify.CryptoPolicy // minimum acceptable signature crypto policy
	allowHTTP    bool                // allow insecure http:// URLs for sums/sig
	configDir    string
}

// verifyOne runs the trust-tier orchestration. The returned error signals an
// operational failure (bad input, missing file, fetch error) — exit code 1.
// A non-error return always carries a Result whose tier decides success vs.
// refusal. Signed verification never silently downgrades to a pinned hash.
func verifyOne(ctx context.Context, in verifyInput) (verify.Result, error) {
	var reqFpr string
	if strings.TrimSpace(in.keyReq) != "" {
		var err error
		reqFpr, err = pgp.ValidateFingerprint(in.keyReq)
		if err != nil {
			return verify.Result{}, err
		}
	}
	in.keyReq = reqFpr

	path, ok := fetcher.LocalPath(in.file)
	if !ok {
		return verify.Result{}, fmt.Errorf("%s: the file to verify must be local (got a remote URL)", in.file)
	}
	actual, err := hasher.SHA256File(path)
	if err != nil {
		return verify.Result{}, err
	}
	name := in.name
	if name == "" {
		name = filepath.Base(path)
	}

	hasSigned := in.sumsRef != "" && in.sigRef != ""
	hasPin := in.hash != ""

	if !hasSigned && !hasPin {
		return verify.Result{
			Tier:       verify.TierUnverified,
			File:       path,
			ActualHash: actual,
			Reason:     "no trusted source given; pass --sums with --sig, or --hash",
		}, nil
	}

	if hasSigned {
		r, opErr := attemptSigned(ctx, in, path, name, actual)
		if opErr != nil {
			return verify.Result{}, opErr
		}
		if !r.Tier.OK() {
			return r, nil
		}
		if hasPin {
			pinRes := verify.PinnedHash(path, actual, in.hash)
			if !pinRes.Tier.OK() {
				return verify.Result{
					Tier:           verify.TierUnverified,
					File:           path,
					ActualHash:     actual,
					ExpectedHash:   pinRes.ExpectedHash,
					KeyFingerprint: r.KeyFingerprint,
					Reason:         fmt.Sprintf("matched signed sums, but pinned hash check failed: %s", pinRes.Reason),
				}, nil
			}
		}
		return verify.EnforceMinTier(r, in.minTier), nil
	}

	r := verify.PinnedHash(path, actual, in.hash)
	return verify.EnforceMinTier(r, in.minTier), nil
}

// attemptSigned fetches the sums + signature, verifies the signature against the
// trusted keystore, and checks the file's hash against the signed sums.
func attemptSigned(ctx context.Context, in verifyInput, path, name, actual string) (verify.Result, error) {
	fetchOpts := fetcher.Options{AllowHTTP: in.allowHTTP}
	sumsData, err := fetcher.FetchWithOptions(ctx, in.sumsRef, fetchOpts)
	if err != nil {
		return verify.Result{}, err
	}
	sigData, err := fetcher.FetchWithOptions(ctx, in.sigRef, fetchOpts)
	if err != nil {
		return verify.Result{}, err
	}

	store, err := keystore.Open(in.configDir)
	if err != nil {
		return verify.Result{}, err
	}
	keyring, err := store.Keyring()
	if err != nil {
		return verify.Result{}, err
	}

	base := verify.Result{File: path, ActualHash: actual}
	if len(keyring) == 0 {
		base.Tier = verify.TierUnverified
		base.Reason = "no trusted keys; import the signer's key with 'veripkg trust-key <keyfile>'"
		return base, nil
	}

	sigInfo, err := pgp.VerifyDetachedInfo(keyring, sumsData, sigData)
	if err != nil {
		base.Tier = verify.TierUnverified
		base.Reason = classifySignatureError(err)
		return base, nil
	}
	primaryAlg := ""
	if sigInfo.PrimaryAlgorithm != sigInfo.Algorithm {
		primaryAlg = sigInfo.PrimaryAlgorithm
	}
	if in.keyReq != "" && sigInfo.Fingerprint != in.keyReq {
		base.Tier = verify.TierUnverified
		base.KeyFingerprint = sigInfo.Fingerprint
		base.SignatureAlgorithm = sigInfo.Algorithm
		base.PrimaryAlgorithm = primaryAlg
		base.HashAlgorithm = sigInfo.HashAlgorithm
		base.PostQuantum = sigInfo.PostQuantum
		base.Reason = fmt.Sprintf("sums signed by %s, but --key required %s", sigInfo.Fingerprint, in.keyReq)
		return base, nil
	}

	sums, err := sumsfile.Parse(strings.NewReader(string(sumsData)))
	if err != nil {
		return verify.Result{}, fmt.Errorf("parsing sums: %w", err)
	}
	r := verify.SignedSums(path, name, actual, sums, sigInfo.Fingerprint)
	r.SignatureAlgorithm = sigInfo.Algorithm
	r.PrimaryAlgorithm = primaryAlg
	r.HashAlgorithm = sigInfo.HashAlgorithm
	r.PostQuantum = sigInfo.PostQuantum
	return verify.EnforceCryptoPolicy(r, in.cryptoPolicy), nil
}

func classifySignatureError(err error) string {
	switch {
	case pgp.IsKeyRevoked(err):
		return "signing key has been REVOKED — do not trust this file"
	case pgp.IsKeyExpired(err):
		return "signing key has expired"
	case pgp.IsSignatureExpired(err):
		return "sums signature has expired"
	case pgp.IsWeakAlgorithm(err):
		return fmt.Sprintf("sums signature uses a rejected weak algorithm (%v)", err)
	case pgp.IsUnknownIssuer(err):
		return "sums signature did not verify against any trusted key; import the signer's key with 'veripkg trust-key <keyfile>' if you trust it"
	default:
		return fmt.Sprintf("sums signature verification failed: %v", err)
	}
}
