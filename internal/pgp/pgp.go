// Package pgp verifies detached OpenPGP signatures using a pure-Go
// implementation (ProtonMail go-crypto openpgp/v2), so veripkg needs no system
// gpg.
//
// It answers two questions: did this detached signature verify against one of
// these explicitly trusted keys, and which key/signature algorithms were used?
// It does not manage trust — the caller supplies only keys it already trusts
// (see internal/keystore).
package pgp

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// Keyring is a set of trusted public keys.
type Keyring = openpgp.EntityList

// Entity is an OpenPGP primary key bundle (with optional identities and subkeys).
type Entity = openpgp.Entity

// SignatureInfo describes a verified detached OpenPGP signature.
type SignatureInfo struct {
	Fingerprint        string // primary key fingerprint (40-char v4 or 64-char v6 uppercase hex)
	SigningFingerprint string // signing key or subkey fingerprint
	Algorithm          string // normalized signing key algorithm (e.g. "rsa-4096", "ecdsa-p256", "ed25519", "mldsa65-ed25519")
	PrimaryAlgorithm   string // normalized primary key algorithm
	HashAlgorithm      string // normalized signature digest (e.g. "sha256", "sha384", "sha512")
	PostQuantum        bool   // true when both signing and primary keys use post-quantum algorithms
}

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
// fingerprint of the signing primary key. Both armored (.asc) and binary (.sig)
// signatures are accepted.
func VerifyDetached(keyring Keyring, signed, sig []byte) (fingerprint string, err error) {
	info, err := VerifyDetachedInfo(keyring, signed, sig)
	if err != nil {
		return "", err
	}
	return info.Fingerprint, nil
}

// VerifyDetachedInfo checks that sig is a valid detached signature over signed
// made by one of the keys in keyring, verifies that the primary and signing
// keys remain unrevoked and unexpired at the current time, and returns metadata
// about the signer and cryptographic algorithms used.
func VerifyDetachedInfo(keyring Keyring, signed, sig []byte) (SignatureInfo, error) {
	if len(keyring) == 0 {
		return SignatureInfo{}, fmt.Errorf("no trusted keys provided")
	}

	var sigReader io.Reader = bytes.NewReader(sig)
	if isArmoredSignature(sig) {
		block, err := armor.Decode(bytes.NewReader(sig))
		if err != nil {
			return SignatureInfo{}, fmt.Errorf("signature verification failed: %w", err)
		}
		if block.Type != openpgp.SignatureType {
			return SignatureInfo{}, fmt.Errorf("signature verification failed: expected %s block, got %s", openpgp.SignatureType, block.Type)
		}
		sigReader = block.Body
	}

	md, err := openpgp.VerifyDetachedSignatureReader(keyring, bytes.NewReader(signed), sigReader, nil)
	if err != nil {
		return SignatureInfo{}, fmt.Errorf("signature verification failed: %w", err)
	}
	if _, err := io.Copy(io.Discard, md.UnverifiedBody); err != nil {
		return SignatureInfo{}, fmt.Errorf("signature verification failed: %w", err)
	}
	if md.SignatureError != nil {
		return SignatureInfo{}, fmt.Errorf("signature verification failed: %w", md.SignatureError)
	}
	if md.SignedBy == nil || md.SignedBy.Entity == nil || md.SignedBy.Entity.PrimaryKey == nil || md.SignedBy.PublicKey == nil || md.Signature == nil {
		return SignatureInfo{}, fmt.Errorf("signature valid but signer key is unknown")
	}

	// openpgp/v2 verifies key validity at signature creation time; check again
	// at now so keys that were revoked or expired after signing are refused.
	now := time.Now()
	if _, err := md.SignedBy.Entity.VerifyPrimaryKey(now, nil); err != nil {
		return SignatureInfo{}, fmt.Errorf("signature verification failed: %w", err)
	}
	if !md.SignedBy.IsPrimary() {
		if err := verifySubkeyValidAt(md.SignedBy.Entity, md.SignedBy.PublicKey.Fingerprint, now); err != nil {
			return SignatureInfo{}, fmt.Errorf("signature verification failed: %w", err)
		}
	}

	primaryPK := md.SignedBy.Entity.PrimaryKey
	signingPK := md.SignedBy.PublicKey
	return SignatureInfo{
		Fingerprint:        Fingerprint(primaryPK.Fingerprint),
		SigningFingerprint: Fingerprint(signingPK.Fingerprint),
		Algorithm:          KeyAlgorithm(signingPK),
		PrimaryAlgorithm:   KeyAlgorithm(primaryPK),
		HashAlgorithm:      HashName(md.Signature.Hash),
		PostQuantum:        IsPostQuantumKey(signingPK) && IsPostQuantumKey(primaryPK),
	}, nil
}

func verifySubkeyValidAt(entity *openpgp.Entity, fpr []byte, now time.Time) error {
	for i := range entity.Subkeys {
		if bytes.Equal(entity.Subkeys[i].PublicKey.Fingerprint, fpr) {
			_, err := entity.Subkeys[i].Verify(now, nil)
			return err
		}
	}
	return fmt.Errorf("signing subkey %s not found on entity", Fingerprint(fpr))
}

func isArmoredSignature(sig []byte) bool {
	return bytes.Contains(sig, []byte("-----BEGIN PGP SIGNATURE-----"))
}

// KeyAlgorithm returns a normalized lowercase identifier describing pk's public
// key algorithm and curve/modulus size (for example "rsa-4096", "ecdsa-p384",
// "ed25519", "ed448", "mldsa65-ed25519", "slhdsa-shake-128f").
func KeyAlgorithm(pk *packet.PublicKey) string {
	if pk == nil {
		return ""
	}
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly, packet.PubKeyAlgoRSAEncryptOnly:
		if bits, err := pk.BitLength(); err == nil && bits > 0 {
			return fmt.Sprintf("rsa-%d", bits)
		}
		return "rsa"
	case packet.PubKeyAlgoECDSA:
		curve, err := pk.Curve()
		if err != nil || curve == "" {
			return "ecdsa"
		}
		switch curve {
		case packet.CurveNistP256:
			return "ecdsa-p256"
		case packet.CurveNistP384:
			return "ecdsa-p384"
		case packet.CurveNistP521:
			return "ecdsa-p521"
		case packet.CurveSecP256k1:
			return "ecdsa-secp256k1"
		case packet.CurveBrainpoolP256:
			return "ecdsa-brainpool-p256"
		case packet.CurveBrainpoolP384:
			return "ecdsa-brainpool-p384"
		case packet.CurveBrainpoolP512:
			return "ecdsa-brainpool-p512"
		default:
			return "ecdsa-" + strings.ToLower(string(curve))
		}
	case packet.PubKeyAlgoEdDSA:
		if curve, err := pk.Curve(); err == nil && curve == packet.Curve448 {
			return "ed448"
		}
		return "ed25519"
	case packet.PubKeyAlgoEd25519:
		return "ed25519"
	case packet.PubKeyAlgoEd448:
		return "ed448"
	case packet.PubKeyAlgoMldsa65Ed25519:
		return "mldsa65-ed25519"
	case packet.PubKeyAlgoMldsa87Ed448:
		return "mldsa87-ed448"
	case packet.PubKeyAlgoSlhdsaShake128s:
		return "slhdsa-shake-128s"
	case packet.PubKeyAlgoSlhdsaShake128f:
		return "slhdsa-shake-128f"
	case packet.PubKeyAlgoSlhdsaShake256s:
		return "slhdsa-shake-256s"
	case packet.PubKeyAlgoDSA:
		return "dsa"
	case packet.PubKeyAlgoElGamal:
		return "elgamal"
	default:
		return fmt.Sprintf("alg-%d", pk.PubKeyAlgo)
	}
}

// IsPostQuantumKey reports whether pk uses a post-quantum OpenPGP algorithm.
func IsPostQuantumKey(pk *packet.PublicKey) bool {
	if pk == nil {
		return false
	}
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoMldsa65Ed25519,
		packet.PubKeyAlgoMldsa87Ed448,
		packet.PubKeyAlgoSlhdsaShake128s,
		packet.PubKeyAlgoSlhdsaShake128f,
		packet.PubKeyAlgoSlhdsaShake256s:
		return true
	default:
		return false
	}
}

// HashName returns a normalized lowercase identifier for h.
func HashName(h crypto.Hash) string {
	switch h {
	case crypto.SHA256:
		return "sha256"
	case crypto.SHA384:
		return "sha384"
	case crypto.SHA512:
		return "sha512"
	case crypto.SHA224:
		return "sha224"
	case crypto.SHA3_256:
		return "sha3-256"
	case crypto.SHA3_384:
		return "sha3-384"
	case crypto.SHA3_512:
		return "sha3-512"
	case crypto.SHA1:
		return "sha1"
	case crypto.MD5:
		return "md5"
	case crypto.RIPEMD160:
		return "ripemd160"
	default:
		if h == 0 {
			return "unknown"
		}
		return strings.ToLower(h.String())
	}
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
	if err == nil {
		return false
	}
	var weak pgperrors.WeakAlgorithmError
	if errors.As(err, &weak) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "insecure message hash algorithm") ||
		strings.Contains(msg, "insecure hash algorithm")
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
	Algorithm   string
	PostQuantum bool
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
		Algorithm:   KeyAlgorithm(e.PrimaryKey),
		PostQuantum: IsPostQuantumKey(e.PrimaryKey),
		Created:     e.PrimaryKey.CreationTime.UTC(),
		Revoked:     e.Revoked(now),
	}
	for name := range e.Identities {
		info.UserIDs = append(info.UserIDs, name)
	}
	sort.Strings(info.UserIDs)

	primarySelfSig, err := e.VerifyPrimaryKey(now, nil)
	if errors.Is(err, pgperrors.ErrKeyRevoked) {
		info.Revoked = true
	}
	if errors.Is(err, pgperrors.ErrKeyExpired) {
		info.Expired = true
	}
	if primarySelfSig == nil {
		primarySelfSig, _ = e.PrimarySelfSignature(time.Time{}, nil)
	}
	if primarySelfSig != nil && primarySelfSig.KeyLifetimeSecs != nil && *primarySelfSig.KeyLifetimeSecs > 0 {
		exp := info.Created.Add(time.Duration(*primarySelfSig.KeyLifetimeSecs) * time.Second)
		info.Expires = &exp
		if !now.Before(exp) {
			info.Expired = true
		}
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
