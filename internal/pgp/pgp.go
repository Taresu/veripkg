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
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading armored key: %w", err)
	}
	el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if (err != nil || len(el) == 0) && hasV5KeyPacket(data) {
		return nil, ErrV5Key
	}
	if err != nil {
		return nil, fmt.Errorf("reading armored key: %w", err)
	}
	return el, nil
}

// ErrV5Key reports an OpenPGP v5 key, the non-standard LibrePGP format GnuPG
// 2.3+/2.4 uses for Ed448/X448. go-crypto rejects it (RFC 9580 replaced v5
// with v6), so name the cause instead of a generic parse error.
var ErrV5Key = errors.New("reading key: OpenPGP v5 keys (GnuPG 2.3+/2.4 Ed448/X448) are not supported; use a v6 key (RFC 9580) or RSA >= 3072 / ECDSA P-384")

// hasV5KeyPacket reports whether data (armored or binary) contains a public
// or secret key or subkey packet with version 5.
func hasV5KeyPacket(data []byte) bool {
	var r io.Reader = bytes.NewReader(data)
	if block, err := armor.Decode(bytes.NewReader(data)); err == nil {
		r = block.Body
	}
	or := packet.NewOpaqueReader(r)
	for {
		op, err := or.Next()
		if err != nil {
			return false
		}
		switch op.Tag {
		case 5, 6, 7, 14: // secret key, public key, secret subkey, public subkey
			if len(op.Contents) > 0 && op.Contents[0] == 5 {
				return true
			}
		}
	}
}

// ReadKeys parses public keys, trying armored form first and falling back to
// binary keyring form.
func ReadKeys(data []byte) (Keyring, error) {
	if el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data)); err == nil && len(el) > 0 {
		return el, nil
	}
	el, err := openpgp.ReadKeyRing(bytes.NewReader(data))
	if (err != nil || len(el) == 0) && hasV5KeyPacket(data) {
		return nil, ErrV5Key
	}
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

	var rawSig []byte
	if isArmoredSignature(sig) {
		block, err := armor.Decode(bytes.NewReader(sig))
		if err != nil {
			return SignatureInfo{}, fmt.Errorf("malformed armored signature: %w", err)
		}
		if block.Type != openpgp.SignatureType {
			return SignatureInfo{}, fmt.Errorf("expected %s block, got %s", openpgp.SignatureType, block.Type)
		}
		rawSig, err = io.ReadAll(block.Body)
		if err != nil {
			return SignatureInfo{}, fmt.Errorf("reading armored signature: %w", err)
		}
	} else {
		rawSig = sig
	}

	md, err := openpgp.VerifyDetachedSignatureReader(keyring, bytes.NewReader(signed), bytes.NewReader(rawSig), nil)
	if err != nil {
		return SignatureInfo{}, diagnoseDetachedError(keyring, rawSig, err)
	}
	if _, err := io.Copy(io.Discard, md.UnverifiedBody); err != nil {
		return SignatureInfo{}, diagnoseDetachedError(keyring, rawSig, err)
	}
	if md.SignatureError != nil {
		return SignatureInfo{}, diagnoseDetachedError(keyring, rawSig, md.SignatureError)
	}
	if md.SignedBy == nil || md.SignedBy.Entity == nil || md.SignedBy.Entity.PrimaryKey == nil || md.SignedBy.PublicKey == nil || md.Signature == nil {
		return SignatureInfo{}, fmt.Errorf("signature valid but signer key is unknown")
	}

	// openpgp/v2 verifies key validity at signature creation time; check again
	// at now so keys that were revoked or expired after signing are refused.
	now := time.Now()
	if _, err := md.SignedBy.Entity.VerifyPrimaryKey(now, nil); err != nil {
		return SignatureInfo{}, err
	}
	if !md.SignedBy.IsPrimary() {
		if err := verifySubkeyValidAt(md.SignedBy.Entity, md.SignedBy.PublicKey.Fingerprint, now); err != nil {
			return SignatureInfo{}, err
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
			if _, err := entity.Subkeys[i].Verify(now, nil); err != nil {
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("signing subkey %s not found on entity", Fingerprint(fpr))
}

// diagnoseDetachedError inspects raw detached signature packets and trusted
// entities when openpgp/v2 rejects a signature so weak message hashes, weak
// primary/signing subkeys, and revoked/expired subkeys surface specific errors
// instead of generic ErrUnknownIssuer or "no valid signing or verifying key found".
func diagnoseDetachedError(keyring Keyring, rawSig []byte, origErr error) error {
	if IsKeyRevoked(origErr) || IsKeyExpired(origErr) || IsSignatureExpired(origErr) || IsWeakAlgorithm(origErr) {
		return origErr
	}

	// Read packets opaquely: go-crypto refuses to parse signatures whose hash
	// algorithm it does not implement (MD5, RIPEMD-160), silently dropping them
	// and turning the failure into ErrUnknownIssuer. Inspect the raw hash id
	// first so those surface as weak-algorithm refusals.
	var sigPkts []*packet.Signature
	or := packet.NewOpaqueReader(bytes.NewReader(rawSig))
	for {
		op, err := or.Next()
		if err != nil {
			break
		}
		if op.Tag != packetTagSignature {
			continue
		}
		if name, weak := rawSignatureWeakHash(op.Contents); weak {
			return pgperrors.WeakAlgorithmError("insecure message hash algorithm: " + name)
		}
		p, err := op.Parse()
		if err != nil {
			continue
		}
		if sig, ok := p.(*packet.Signature); ok {
			sigPkts = append(sigPkts, sig)
		}
	}
	if len(sigPkts) == 0 {
		return origErr
	}

	var nilCfg *packet.Config
	now := time.Now()
	for _, sig := range sigPkts {
		if nilCfg.RejectMessageHashAlgorithm(sig.Hash) {
			return pgperrors.WeakAlgorithmError("insecure message hash algorithm: " + HashName(sig.Hash))
		}
	}

	for _, sig := range sigPkts {
		for _, entity := range keyring {
			if entity == nil || entity.PrimaryKey == nil {
				continue
			}
			if matchesSignatureIssuer(entity.PrimaryKey, sig) {
				if err := checkPublicKeyStrength(entity.PrimaryKey); err != nil {
					return err
				}
				if _, err := entity.VerifyPrimaryKey(now, nil); err != nil {
					if IsKeyRevoked(err) || IsKeyExpired(err) || IsWeakAlgorithm(err) {
						return err
					}
				}
			}
			for i := range entity.Subkeys {
				sk := &entity.Subkeys[i]
				if sk.PublicKey == nil || !matchesSignatureIssuer(sk.PublicKey, sig) {
					continue
				}
				if err := checkPublicKeyStrength(entity.PrimaryKey); err != nil {
					return err
				}
				if _, err := entity.VerifyPrimaryKey(now, nil); err != nil {
					if IsKeyRevoked(err) || IsKeyExpired(err) || IsWeakAlgorithm(err) {
						return err
					}
				}
				if err := checkPublicKeyStrength(sk.PublicKey); err != nil {
					return pgperrors.WeakAlgorithmError("signing subkey: " + err.Error())
				}
				if _, err := sk.Verify(now, nil); err != nil {
					if IsKeyRevoked(err) {
						return fmt.Errorf("signing subkey %w", pgperrors.ErrKeyRevoked)
					}
					if IsKeyExpired(err) {
						return fmt.Errorf("signing subkey %w", pgperrors.ErrKeyExpired)
					}
					if IsWeakAlgorithm(err) {
						return err
					}
				}
				if sk.Revoked(nil, now) {
					return fmt.Errorf("signing subkey %w", pgperrors.ErrKeyRevoked)
				}
			}
		}
	}
	return origErr
}

// packetTagSignature is the OpenPGP packet tag of a Signature packet (RFC 9580 §5.2).
const packetTagSignature = 2

// rawSignatureWeakHash reports whether the body of a Signature packet names a
// legacy hash algorithm (MD5, SHA-1, RIPEMD-160) by its OpenPGP id, without
// relying on go-crypto being able to parse the packet.
func rawSignatureWeakHash(body []byte) (string, bool) {
	if len(body) == 0 {
		return "", false
	}
	var hashID byte
	switch body[0] {
	case 3: // version, hashed len (5), type, time(4), key id(8), pk algo, hash algo
		if len(body) < 17 {
			return "", false
		}
		hashID = body[16]
	case 4, 5, 6: // version, type, pk algo, hash algo
		if len(body) < 4 {
			return "", false
		}
		hashID = body[3]
	default:
		return "", false
	}
	switch hashID {
	case 1:
		return "md5", true
	case 2:
		return "sha1", true
	case 3:
		return "ripemd160", true
	}
	return "", false
}

func matchesSignatureIssuer(pk *packet.PublicKey, sig *packet.Signature) bool {
	if pk == nil || sig == nil {
		return false
	}
	if len(sig.IssuerFingerprint) > 0 && bytes.Equal(pk.Fingerprint, sig.IssuerFingerprint) {
		return true
	}
	if sig.IssuerKeyId != nil && pk.KeyId == *sig.IssuerKeyId {
		return true
	}
	return false
}

func checkPublicKeyStrength(pk *packet.PublicKey) error {
	var nilCfg *packet.Config
	if nilCfg.RejectPublicKeyAlgorithm(pk.PubKeyAlgo) {
		return pgperrors.WeakAlgorithmError("public key algorithm " + KeyAlgorithm(pk))
	}
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly:
		bits, err := pk.BitLength()
		if err != nil || bits < nilCfg.MinimumRSABits() {
			return pgperrors.WeakAlgorithmError(fmt.Sprintf("minimum rsa length is %d got %d", nilCfg.MinimumRSABits(), bits))
		}
	case packet.PubKeyAlgoECDH, packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoECDSA:
		curve, err := pk.Curve()
		if err != nil || nilCfg.RejectCurve(curve) {
			return pgperrors.WeakAlgorithmError("elliptic curve " + curve)
		}
	}
	return nil
}

// ClassifyVerifyError maps low-level OpenPGP verification errors to an
// explicit, user- and agent-safe refusal reason without emitting misleading
// trust-key suggestions or duplicated prefixes.
func ClassifyVerifyError(err error) string {
	switch {
	case IsKeyRevoked(err):
		return "signing key or subkey has been REVOKED — do not trust this file"
	case IsKeyExpired(err):
		return "signing key or subkey has expired"
	case IsSignatureExpired(err):
		return "sums signature has expired"
	case IsWeakAlgorithm(err):
		return fmt.Sprintf("sums signature uses a rejected weak algorithm (%v)", err)
	case IsUnknownIssuer(err):
		return "sums signature issuer does not match any trusted key in keystore"
	default:
		return fmt.Sprintf("sums signature verification failed: %v", err)
	}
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
	Subkeys     []SubkeyInfo
}

// SubkeyInfo describes a subkey bound to a primary key and its validity status.
// The crypto policy checks the subkey that actually signs, which can differ
// from the primary (for example an RSA-4096 primary with a signing subkey).
type SubkeyInfo struct {
	Fingerprint string
	Algorithm   string
	PostQuantum bool
	CanSign     bool
	CanEncrypt  bool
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
	for i := range e.Subkeys {
		if sk := inspectSubkey(&e.Subkeys[i], now); sk != nil {
			info.Subkeys = append(info.Subkeys, *sk)
		}
	}
	return info
}

func inspectSubkey(sk *openpgp.Subkey, now time.Time) *SubkeyInfo {
	if sk.PublicKey == nil {
		return nil
	}
	info := &SubkeyInfo{
		Fingerprint: Fingerprint(sk.PublicKey.Fingerprint),
		Algorithm:   KeyAlgorithm(sk.PublicKey),
		PostQuantum: IsPostQuantumKey(sk.PublicKey),
		Created:     sk.PublicKey.CreationTime.UTC(),
	}
	_, err := sk.Verify(now, nil)
	if errors.Is(err, pgperrors.ErrKeyRevoked) || sk.Revoked(nil, now) {
		info.Revoked = true
	}
	if errors.Is(err, pgperrors.ErrKeyExpired) {
		info.Expired = true
	}
	// Read flags and lifetime from the latest binding signature regardless of
	// expiry, so an expired subkey still shows what it was for.
	if binding, berr := sk.LatestValidBindingSignature(time.Time{}, nil); berr == nil && binding != nil {
		info.CanSign = binding.FlagsValid && binding.FlagSign
		info.CanEncrypt = binding.FlagsValid && (binding.FlagEncryptCommunications || binding.FlagEncryptStorage)
		if binding.KeyLifetimeSecs != nil && *binding.KeyLifetimeSecs > 0 {
			exp := info.Created.Add(time.Duration(*binding.KeyLifetimeSecs) * time.Second)
			info.Expires = &exp
			if !now.Before(exp) {
				info.Expired = true
			}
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
