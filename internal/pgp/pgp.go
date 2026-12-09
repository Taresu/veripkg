// Package pgp verifies detached OpenPGP signatures using a pure-Go
// implementation (ProtonMail go-crypto), so veripkg needs no system gpg.
//
// It answers one question: was this signed content signed by one of these
// trusted keys, and if so, which one? It does not manage trust — the caller
// supplies only keys it already trusts (see internal/keystore).
package pgp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
)

// Keyring is a set of trusted public keys.
type Keyring = openpgp.EntityList

// ReadArmoredKeys parses one or more ASCII-armored ("-----BEGIN PGP PUBLIC
// KEY BLOCK-----") public keys.
func ReadArmoredKeys(r io.Reader) (Keyring, error) {
	el, err := openpgp.ReadArmoredKeyRing(r)
	if err != nil {
		return nil, fmt.Errorf("reading armored key: %w", err)
	}
	return el, nil
}

// ReadKeys parses public keys, trying armored form first and falling back to
// binary keyring form.
func ReadKeys(data []byte) (Keyring, error) {
	if el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data)); err == nil {
		return el, nil
	}
	el, err := openpgp.ReadKeyRing(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("reading key: not valid armored or binary OpenPGP key")
	}
	return el, nil
}

// VerifyDetached checks that sig is a valid detached signature over signed,
// made by one of the keys in keyring. On success it returns the uppercase hex
// fingerprint of the signing key. Both armored (.asc) and binary (.sig)
// signatures are accepted.
func VerifyDetached(keyring Keyring, signed, sig []byte) (fingerprint string, err error) {
	if len(keyring) == 0 {
		return "", fmt.Errorf("no trusted keys provided")
	}

	var signer *openpgp.Entity
	if isArmoredSignature(sig) {
		signer, err = openpgp.CheckArmoredDetachedSignature(
			keyring, bytes.NewReader(signed), bytes.NewReader(sig), nil)
	} else {
		signer, err = openpgp.CheckDetachedSignature(
			keyring, bytes.NewReader(signed), bytes.NewReader(sig), nil)
	}
	if err != nil {
		return "", fmt.Errorf("signature verification failed: %w", err)
	}
	if signer == nil || signer.PrimaryKey == nil {
		return "", fmt.Errorf("signature valid but signer key is unknown")
	}
	return Fingerprint(signer.PrimaryKey.Fingerprint), nil
}

func isArmoredSignature(sig []byte) bool {
	return bytes.Contains(sig, []byte("-----BEGIN PGP SIGNATURE-----"))
}

// IsKeyRevoked reports whether err indicates the signing key was revoked.
func IsKeyRevoked(err error) bool { return errors.Is(err, pgperrors.ErrKeyRevoked) }

// IsKeyExpired reports whether err indicates the signing key has expired.
func IsKeyExpired(err error) bool { return errors.Is(err, pgperrors.ErrKeyExpired) }

// IsSignatureExpired reports whether err indicates the signature has expired.
func IsSignatureExpired(err error) bool { return errors.Is(err, pgperrors.ErrSignatureExpired) }

// IsUnknownIssuer reports whether err indicates no matching trusted key was found.
func IsUnknownIssuer(err error) bool { return errors.Is(err, pgperrors.ErrUnknownIssuer) }

// IsWeakAlgorithm reports whether err indicates a weak cryptographic algorithm was rejected.
func IsWeakAlgorithm(err error) bool {
	var weak pgperrors.WeakAlgorithmError
	return errors.As(err, &weak)
}

// ValidateFingerprint normalizes an OpenPGP fingerprint (removing whitespace and
// uppercasing) and requires a full v4 (40 hex chars) or v6 (64 hex chars)
// fingerprint. Short key IDs are rejected because they are vulnerable to collision attacks.
func ValidateFingerprint(fpr string) (string, error) {
	norm := strings.ToUpper(strings.Join(strings.Fields(fpr), ""))
	if len(norm) != 40 && len(norm) != 64 {
		return "", fmt.Errorf("invalid fingerprint %q: full 40-char (v4) or 64-char (v6) hex fingerprint required", fpr)
	}
	for _, c := range norm {
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return "", fmt.Errorf("invalid fingerprint %q: non-hex character %q", fpr, c)
		}
	}
	return norm, nil
}

// KeyInfo describes an OpenPGP primary key and its validity status.
type KeyInfo struct {
	Fingerprint string
	UserIDs     []string
	Created     time.Time
	Expires     *time.Time
	Revoked     bool
	Expired     bool
}

// InspectEntity extracts metadata and revocation/expiry status from an OpenPGP entity.
func InspectEntity(e *openpgp.Entity, now time.Time) KeyInfo {
	info := KeyInfo{
		Fingerprint: Fingerprint(e.PrimaryKey.Fingerprint),
		Created:     e.PrimaryKey.CreationTime.UTC(),
		Revoked:     e.Revoked(now),
	}
	for name := range e.Identities {
		info.UserIDs = append(info.UserIDs, name)
	}
	sort.Strings(info.UserIDs)

	primarySelfSig, primaryIdentity := e.PrimarySelfSignature()
	if primaryIdentity != nil && primaryIdentity.Revoked(now) {
		info.Revoked = true
	}
	info.Expired = e.PrimaryKey.KeyExpired(primarySelfSig, now)
	if primarySelfSig != nil && primarySelfSig.KeyLifetimeSecs != nil && *primarySelfSig.KeyLifetimeSecs > 0 {
		exp := info.Created.Add(time.Duration(*primarySelfSig.KeyLifetimeSecs) * time.Second)
		info.Expires = &exp
	}
	return info
}

// InspectKeys parses key material and returns KeyInfo for every key present.
func InspectKeys(data []byte) ([]KeyInfo, error) {
	el, err := ReadKeys(data)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]KeyInfo, 0, len(el))
	for _, e := range el {
		out = append(out, InspectEntity(e, now))
	}
	return out, nil
}

// Fingerprint renders a key fingerprint as uppercase hex with no separators.
func Fingerprint(fp []byte) string {
	return strings.ToUpper(hex.EncodeToString(fp))
}
