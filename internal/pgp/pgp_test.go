package pgp

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // intentionally testing rejection of legacy DSA keys
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	v1openpgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// newTestEntity creates an in-memory signing keypair with the given config.
func newTestEntity(t *testing.T, cfg *packet.Config) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Test Signer", "veripkg test", "signer@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// pubKeyring serializes an entity's public key and reads it back as a keyring,
// mirroring how a user-supplied public key would be loaded.
func pubKeyring(t *testing.T, e *openpgp.Entity) Keyring {
	t.Helper()
	var buf bytes.Buffer
	if err := e.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	kr, err := ReadKeys(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func signDetached(t *testing.T, e *openpgp.Entity, msg []byte, cfg *packet.Config) []byte {
	t.Helper()
	var sig bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sig, []*openpgp.Entity{e}, bytes.NewReader(msg), &openpgp.SignParams{Config: cfg}); err != nil {
		t.Fatal(err)
	}
	return sig.Bytes()
}

func TestVerifyDetachedGood(t *testing.T) {
	e := newTestEntity(t, nil)
	kr := pubKeyring(t, e)
	msg := []byte("SHA256SUMS content\n")
	sig := signDetached(t, e, msg, nil)

	fpr, err := VerifyDetached(kr, msg, sig)
	if err != nil {
		t.Fatalf("expected valid signature: %v", err)
	}
	want := Fingerprint(e.PrimaryKey.Fingerprint)
	if fpr != want {
		t.Fatalf("fingerprint = %q, want %q", fpr, want)
	}
}

func TestVerifyDetachedTamperedContent(t *testing.T) {
	e := newTestEntity(t, nil)
	kr := pubKeyring(t, e)
	sig := signDetached(t, e, []byte("original\n"), nil)

	if _, err := VerifyDetached(kr, []byte("tampered\n"), sig); err == nil {
		t.Fatal("expected failure for tampered content")
	}
}

func TestVerifyDetachedWrongKey(t *testing.T) {
	signer := newTestEntity(t, nil)
	other := newTestEntity(t, nil)
	msg := []byte("data\n")
	sig := signDetached(t, signer, msg, nil)

	// Keyring contains only the unrelated key.
	if _, err := VerifyDetached(pubKeyring(t, other), msg, sig); err == nil {
		t.Fatal("expected failure when signer key absent from keyring")
	}
}

func TestVerifyDetachedNoKeys(t *testing.T) {
	if _, err := VerifyDetached(Keyring{}, []byte("x"), []byte("y")); err == nil {
		t.Fatal("expected failure with empty keyring")
	}
}

// TestVerifyDetachedSubkeySignature locks in the real-world case (observed with
// HashiCorp Terraform): the signature is made by a dedicated *signing subkey*,
// not the primary key. Verification must still succeed against a keyring holding
// the primary, and must report the PRIMARY fingerprint, since that's the identity a
// user trusts with `trust-key` and requires via `--key`.
func TestVerifyDetachedSubkeySignature(t *testing.T) {
	e := newTestEntity(t, &packet.Config{
		Algorithm: packet.PubKeyAlgoRSA,
		RSABits:   3072,
	})
	subCfg := &packet.Config{
		Algorithm: packet.PubKeyAlgoECDSA,
		Curve:     packet.CurveNistP256,
	}
	if err := e.AddSigningSubkey(subCfg); err != nil {
		t.Fatal(err)
	}

	// Sanity: ArmoredDetachSign will pick a signing subkey over the primary, so
	// confirm the chosen signing key is actually a subkey (different key id).
	sk, ok := e.SigningKey(time.Now(), nil)
	if !ok {
		t.Fatal("no signing key selected")
	}
	if sk.PublicKey.KeyId == e.PrimaryKey.KeyId {
		t.Fatal("expected signing to use a subkey, but the primary was selected")
	}

	kr := pubKeyring(t, e)
	msg := []byte("SHA256SUMS content signed by a subkey\n")
	sig := signDetached(t, e, msg, nil)

	info, err := VerifyDetachedInfo(kr, msg, sig)
	if err != nil {
		t.Fatalf("subkey signature should verify: %v", err)
	}
	if want := Fingerprint(e.PrimaryKey.Fingerprint); info.Fingerprint != want {
		t.Fatalf("fingerprint = %q, want primary %q", info.Fingerprint, want)
	}
	if info.Algorithm != "ecdsa-p256" || info.PrimaryAlgorithm != "rsa-3072" {
		t.Fatalf("unexpected algorithms: signing=%q primary=%q", info.Algorithm, info.PrimaryAlgorithm)
	}
}

func TestVerifyDetachedInfoAlgorithmsAndPQC(t *testing.T) {
	tests := []struct {
		name       string
		cfg        *packet.Config
		wantAlg    string
		wantHash   string
		wantPQ     bool
		wantFprLen int
	}{
		{
			name:       "rsa-2048",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048, DefaultHash: crypto.SHA256},
			wantAlg:    "rsa-2048",
			wantHash:   "sha256",
			wantFprLen: 40,
		},
		{
			name:       "rsa-3072",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072, DefaultHash: crypto.SHA256},
			wantAlg:    "rsa-3072",
			wantHash:   "sha256",
			wantFprLen: 40,
		},
		{
			name:       "ecdsa-p256",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256, DefaultHash: crypto.SHA256},
			wantAlg:    "ecdsa-p256",
			wantHash:   "sha256",
			wantFprLen: 40,
		},
		{
			name:       "ecdsa-p384",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, DefaultHash: crypto.SHA384},
			wantAlg:    "ecdsa-p384",
			wantHash:   "sha384",
			wantFprLen: 40,
		},
		{
			name:       "ed25519-v4",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, DefaultHash: crypto.SHA256},
			wantAlg:    "ed25519",
			wantHash:   "sha256",
			wantFprLen: 40,
		},
		{
			name:       "ed448-v6",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoEd448, V6Keys: true, DefaultHash: crypto.SHA512},
			wantAlg:    "ed448",
			wantHash:   "sha512",
			wantFprLen: 64,
		},
		{
			name:       "v6-mldsa65-ed25519",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoMldsa65Ed25519, V6Keys: true, DefaultHash: crypto.SHA256},
			wantAlg:    "mldsa65-ed25519",
			wantHash:   "sha256",
			wantPQ:     true,
			wantFprLen: 64,
		},
		{
			name:       "v6-slhdsa-shake-128f",
			cfg:        &packet.Config{Algorithm: packet.PubKeyAlgoSlhdsaShake128f, V6Keys: true, DefaultHash: crypto.SHA256},
			wantAlg:    "slhdsa-shake-128f",
			wantHash:   "sha256",
			wantPQ:     true,
			wantFprLen: 64,
		},
	}

	msg := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  release.tar.gz\n")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEntity(t, tt.cfg)
			kr := pubKeyring(t, e)
			sig := signDetached(t, e, msg, tt.cfg)

			info, err := VerifyDetachedInfo(kr, msg, sig)
			if err != nil {
				t.Fatalf("VerifyDetachedInfo failed: %v", err)
			}
			if len(info.Fingerprint) != tt.wantFprLen {
				t.Fatalf("fingerprint len = %d (%q), want %d", len(info.Fingerprint), info.Fingerprint, tt.wantFprLen)
			}
			if info.Algorithm != tt.wantAlg {
				t.Errorf("Algorithm = %q, want %q", info.Algorithm, tt.wantAlg)
			}
			if info.PrimaryAlgorithm != tt.wantAlg {
				t.Errorf("PrimaryAlgorithm = %q, want %q", info.PrimaryAlgorithm, tt.wantAlg)
			}
			if info.HashAlgorithm != tt.wantHash {
				t.Errorf("HashAlgorithm = %q, want %q", info.HashAlgorithm, tt.wantHash)
			}
			if info.PostQuantum != tt.wantPQ {
				t.Errorf("PostQuantum = %v, want %v", info.PostQuantum, tt.wantPQ)
			}
		})
	}
}

func TestVerifyDetachedRejectsWeakAlgorithms(t *testing.T) {
	msg := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  release.tar.gz\n")

	t.Run("rsa-1024", func(t *testing.T) {
		cfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 1024, DefaultHash: crypto.SHA256}
		e, err := v1openpgp.NewEntity("Weak", "", "weak@example.com", cfg)
		if err != nil {
			t.Fatal(err)
		}
		var sigBuf, keyBuf bytes.Buffer
		if err := v1openpgp.ArmoredDetachSign(&sigBuf, e, bytes.NewReader(msg), cfg); err != nil {
			t.Fatal(err)
		}
		if err := e.Serialize(&keyBuf); err != nil {
			t.Fatal(err)
		}
		kr, err := ReadKeys(keyBuf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyDetachedInfo(kr, msg, sigBuf.Bytes())
		if err == nil {
			t.Fatal("expected rsa-1024 signature to be rejected")
		}
		if !IsWeakAlgorithm(err) {
			t.Fatalf("expected IsWeakAlgorithm(err) for rsa-1024, got: %v", err)
		}
	})

	t.Run("ecdsa-secp256k1", func(t *testing.T) {
		cfg := &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveSecP256k1, DefaultHash: crypto.SHA256}
		e, err := v1openpgp.NewEntity("Weak", "", "weak@example.com", cfg)
		if err != nil {
			t.Fatal(err)
		}
		var sigBuf, keyBuf bytes.Buffer
		if err := v1openpgp.ArmoredDetachSign(&sigBuf, e, bytes.NewReader(msg), cfg); err != nil {
			t.Fatal(err)
		}
		if err := e.Serialize(&keyBuf); err != nil {
			t.Fatal(err)
		}
		kr, err := ReadKeys(keyBuf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyDetachedInfo(kr, msg, sigBuf.Bytes())
		if err == nil {
			t.Fatal("expected secp256k1 signature to be rejected")
		}
		if !IsWeakAlgorithm(err) {
			t.Fatalf("expected IsWeakAlgorithm(err) for secp256k1, got: %v", err)
		}
	})

	t.Run("sha1-signature", func(t *testing.T) {
		keyCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072, DefaultHash: crypto.SHA256}
		e := newTestEntity(t, keyCfg)
		keyId := e.PrimaryKey.KeyId
		sig := &packet.Signature{
			CreationTime: time.Now().Truncate(time.Second),
			SigType:      packet.SigTypeBinary,
			PubKeyAlgo:   e.PrimaryKey.PubKeyAlgo,
			Hash:         crypto.SHA1,
			IssuerKeyId:  &keyId,
		}
		h := sha1.New()
		h.Write(msg)
		signCfg := &packet.Config{NonDeterministicSignaturesViaNotation: packet.BoolPointer(false)}
		if err := sig.Sign(h, e.PrivateKey, signCfg); err != nil {
			t.Fatal(err)
		}
		var sigBuf bytes.Buffer
		if err := sig.Serialize(&sigBuf); err != nil {
			t.Fatal(err)
		}

		// Sanity check: the signature itself verifies cryptographically when
		// SHA-1 is explicitly permitted.
		kr := pubKeyring(t, e)
		allowSHA1 := &packet.Config{RejectMessageHashAlgorithms: map[crypto.Hash]bool{}}
		if _, _, err := openpgp.VerifyDetachedSignature(kr, bytes.NewReader(msg), bytes.NewReader(sigBuf.Bytes()), allowSHA1); err != nil {
			t.Fatalf("expected permissive SHA-1 sanity check to pass: %v", err)
		}

		// veripkg's VerifyDetachedInfo must reject SHA-1.
		_, err := VerifyDetachedInfo(kr, msg, sigBuf.Bytes())
		if err == nil {
			t.Fatal("expected SHA-1 signature to be rejected")
		}
		if !IsWeakAlgorithm(err) {
			t.Fatalf("expected IsWeakAlgorithm(err) for SHA-1, got: %v", err)
		}
	})

	t.Run("dsa-2048", func(t *testing.T) {
		var params dsa.Parameters                                                           //nolint:staticcheck // testing rejection of legacy DSA keys
		if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256); err != nil { //nolint:staticcheck // testing rejection of legacy DSA keys
			t.Fatal(err)
		}
		var priv dsa.PrivateKey //nolint:staticcheck // testing rejection of legacy DSA keys
		priv.Parameters = params
		if err := dsa.GenerateKey(&priv, rand.Reader); err != nil { //nolint:staticcheck // testing rejection of legacy DSA keys
			t.Fatal(err)
		}
		now := time.Now().Truncate(time.Second)
		pk := packet.NewDSAPrivateKey(now, &priv)
		uid := packet.NewUserId("Legacy DSA", "", "dsa@example.com")
		isPrimary := true
		selfSig := &packet.Signature{
			CreationTime: now,
			SigType:      packet.SigTypePositiveCert,
			PubKeyAlgo:   pk.PubKeyAlgo,
			Hash:         crypto.SHA256,
			IssuerKeyId:  &pk.KeyId,
			FlagsValid:   true,
			FlagSign:     true,
			FlagCertify:  true,
			IsPrimaryId:  &isPrimary,
		}
		if err := selfSig.SignUserId(uid.Id, &pk.PublicKey, pk, nil); err != nil {
			t.Fatal(err)
		}
		e := &v1openpgp.Entity{
			PrimaryKey: &pk.PublicKey,
			PrivateKey: pk,
			Identities: map[string]*v1openpgp.Identity{
				uid.Id: {
					Name:          uid.Id,
					UserId:        uid,
					SelfSignature: selfSig,
					Signatures:    []*packet.Signature{selfSig},
				},
			},
		}
		var sigBuf, keyBuf bytes.Buffer
		if err := v1openpgp.ArmoredDetachSign(&sigBuf, e, bytes.NewReader(msg), &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
			t.Fatal(err)
		}
		if err := e.Serialize(&keyBuf); err != nil {
			t.Fatal(err)
		}
		kr, err := ReadKeys(keyBuf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		allowDSA := &packet.Config{RejectPublicKeyAlgorithms: map[packet.PublicKeyAlgorithm]bool{}}
		if _, _, err := openpgp.VerifyArmoredDetachedSignature(kr, bytes.NewReader(msg), bytes.NewReader(sigBuf.Bytes()), allowDSA); err != nil {
			t.Fatalf("expected permissive DSA sanity check to pass: %v", err)
		}
		_, err = VerifyDetachedInfo(kr, msg, sigBuf.Bytes())
		if err == nil {
			t.Fatal("expected DSA signature to be rejected")
		}
		if !IsWeakAlgorithm(err) {
			t.Fatalf("expected IsWeakAlgorithm(err) for DSA, got: %v", err)
		}
	})

	t.Run("elgamal-rejected-by-config", func(t *testing.T) {
		var nilCfg *packet.Config
		if !nilCfg.RejectPublicKeyAlgorithm(packet.PubKeyAlgoElGamal) {
			t.Errorf("expected default openpgp/v2 config to reject ElGamal")
		}
		if got := KeyAlgorithm(&packet.PublicKey{PubKeyAlgo: packet.PubKeyAlgoElGamal}); got != "elgamal" {
			t.Errorf("KeyAlgorithm(ElGamal) = %q, want elgamal", got)
		}
	})
}

func TestVerifyDetachedPreservesRevokedKeyError(t *testing.T) {
	e := newTestEntity(t, nil)
	msg := []byte("SHA256SUMS content\n")
	sig := signDetached(t, e, msg, nil)

	if err := e.Revoke(packet.KeyCompromised, "compromised in test", nil); err != nil {
		t.Fatal(err)
	}
	kr := pubKeyring(t, e)

	_, err := VerifyDetached(kr, msg, sig)
	if err == nil {
		t.Fatal("expected error for revoked key")
	}
	if !IsKeyRevoked(err) {
		t.Fatalf("expected IsKeyRevoked(err) to be true, got: %v", err)
	}
	if IsUnknownIssuer(err) {
		t.Fatal("revoked key error was masked as unknown issuer")
	}
}

func TestVerifyDetachedPreservesExpiredKeyError(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour)
	cfg := &packet.Config{
		Time:            func() time.Time { return past },
		KeyLifetimeSecs: 60, // expired ~1h59m ago
	}
	e := newTestEntity(t, cfg)
	msg := []byte("SHA256SUMS content\n")
	sig := signDetached(t, e, msg, cfg)

	kr := pubKeyring(t, e)
	_, err := VerifyDetached(kr, msg, sig)
	if err == nil {
		t.Fatal("expected error for expired key")
	}
	if !IsKeyExpired(err) {
		t.Fatalf("expected IsKeyExpired(err) to be true, got: %v", err)
	}
}

func TestValidateFingerprint(t *testing.T) {
	v4 := strings.Repeat("ab", 20)
	v6 := strings.Repeat("cd", 32)

	got, err := ValidateFingerprint("  ab ab " + strings.Repeat("ab", 18) + " ")
	if err != nil || got != strings.ToUpper(v4) {
		t.Fatalf("v4 normalized = %q, err=%v", got, err)
	}
	got6, err := ValidateFingerprint(v6)
	if err != nil || got6 != strings.ToUpper(v6) {
		t.Fatalf("v6 normalized = %q, err=%v", got6, err)
	}

	for _, bad := range []string{"", "ABCD1234", "1234567890ABCDEF", strings.Repeat("zz", 20), strings.Repeat("a", 39)} {
		if _, err := ValidateFingerprint(bad); err == nil {
			t.Errorf("ValidateFingerprint(%q) expected error, got nil", bad)
		}
	}
}

func TestInspectEntity(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour)
	cfg := &packet.Config{
		Algorithm:       packet.PubKeyAlgoECDSA,
		Curve:           packet.CurveNistP384,
		Time:            func() time.Time { return past },
		KeyLifetimeSecs: 60,
	}
	e := newTestEntity(t, cfg)
	info := InspectEntity(e, time.Now())
	if info.Fingerprint != Fingerprint(e.PrimaryKey.Fingerprint) {
		t.Fatalf("unexpected fingerprint %q", info.Fingerprint)
	}
	if info.Algorithm != "ecdsa-p384" || info.PostQuantum {
		t.Fatalf("unexpected algorithm metadata: alg=%q pq=%v", info.Algorithm, info.PostQuantum)
	}
	if len(info.UserIDs) != 1 || !strings.Contains(info.UserIDs[0], "signer@example.com") {
		t.Fatalf("unexpected UserIDs: %v", info.UserIDs)
	}
	if info.Expires == nil || !info.Expired || info.Revoked {
		t.Fatalf("unexpected expiry/revocation status: %+v", info)
	}
}

func TestVerifyDetachedDiagnosticsWeakHashAndSubkeys(t *testing.T) {
	msg := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  release.tar.gz\n")
	rsaCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072, DefaultHash: crypto.SHA256}

	// go-crypto cannot produce (or even parse) MD5/RIPEMD-160 signatures, so
	// these fixtures are hand-built v4 signature packets naming the hash id.
	for _, tc := range []struct {
		name   string
		hashID byte
	}{
		{"md5-hash-on-trusted-key", 1},
		{"ripemd160-hash-on-trusted-key", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEntity(t, rsaCfg)
			pkt := rawV4SignaturePacket(e.PrimaryKey.KeyId, tc.hashID)

			_, err := VerifyDetachedInfo(pubKeyring(t, e), msg, pkt)
			if !IsWeakAlgorithm(err) {
				t.Fatalf("expected IsWeakAlgorithm, got: %v", err)
			}
			if reason := ClassifyVerifyError(err); strings.Contains(reason, "trust-key") || !strings.Contains(reason, "weak algorithm") {
				t.Fatalf("unexpected reason: %q", reason)
			}
		})
	}

	t.Run("weak-rsa1024-signing-subkey", func(t *testing.T) {
		e := newTestEntity(t, rsaCfg)
		subCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 1024, MinRSABits: 1024, DefaultHash: crypto.SHA256}
		if err := e.AddSigningSubkey(subCfg); err != nil {
			t.Fatal(err)
		}
		var subKeyID uint64
		for i := range e.Subkeys {
			sig, berr := e.Subkeys[i].LatestValidBindingSignature(time.Time{}, nil)
			if berr == nil && sig.FlagSign {
				subKeyID = e.Subkeys[i].PublicKey.KeyId
				break
			}
		}
		if subKeyID == 0 {
			t.Fatal("failed to find added signing subkey")
		}
		sig := signDetached(t, e, msg, &packet.Config{SigningKeyId: subKeyID, DefaultHash: crypto.SHA256, MinRSABits: 1024})

		_, err := VerifyDetachedInfo(pubKeyring(t, e), msg, sig)
		if !IsWeakAlgorithm(err) {
			t.Fatalf("expected IsWeakAlgorithm for RSA-1024 signing subkey, got: %v", err)
		}
		if reason := ClassifyVerifyError(err); strings.Contains(reason, "signature verification failed: signature verification failed:") {
			t.Fatalf("unexpected duplicated prefix in reason: %q", reason)
		}
	})

	t.Run("revoked-signing-subkey", func(t *testing.T) {
		e := newTestEntity(t, rsaCfg)
		subCfg := &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256, DefaultHash: crypto.SHA256}
		if err := e.AddSigningSubkey(subCfg); err != nil {
			t.Fatal(err)
		}
		sig := signDetached(t, e, msg, nil)

		revoked := false
		for i := range e.Subkeys {
			sig, berr := e.Subkeys[i].LatestValidBindingSignature(time.Time{}, nil)
			if berr == nil && sig.FlagSign {
				if err := e.Subkeys[i].Revoke(packet.KeyCompromised, "subkey compromised in test", nil); err != nil {
					t.Fatal(err)
				}
				revoked = true
				break
			}
		}
		if !revoked {
			t.Fatal("expected signing subkey to revoke")
		}

		_, err := VerifyDetachedInfo(pubKeyring(t, e), msg, sig)
		if !IsKeyRevoked(err) {
			t.Fatalf("expected IsKeyRevoked for revoked signing subkey, got: %v", err)
		}
		if reason := ClassifyVerifyError(err); !strings.Contains(reason, "REVOKED") {
			t.Fatalf("expected REVOKED in reason, got: %q", reason)
		}
	})
}

// rawV4SignaturePacket builds a minimal old-format v4 binary-document RSA
// signature packet using the given OpenPGP hash algorithm id and issuer key id.
// The signature MPI is a stub: it only has to reach hash-algorithm checks.
func rawV4SignaturePacket(issuer uint64, hashID byte) []byte {
	body := []byte{4, 0, 1, hashID} // v4, binary, RSA, hash algo
	body = append(body, 0, 0)       // hashed subpackets len = 0
	body = append(body, 0, 10)      // unhashed subpackets len = 10
	body = append(body, 9, 16)      // subpacket len=9, type=16 (issuer key id)
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], issuer)
	body = append(body, id[:]...)
	body = append(body, 0, 0)       // hash prefix
	body = append(body, 0, 8, 0x80) // 1-byte RSA MPI stub
	return append([]byte{0x88, byte(len(body))}, body...)
}

func TestReadKeysRejectsV5WithSpecificError(t *testing.T) {
	// Minimal v5 Ed448 public-key packet as emitted by GnuPG 2.4: version 5,
	// creation time, algo 22 (EdDSA legacy), 4-octet key material length, body.
	body := []byte{5, 0x65, 0, 0, 0, 22, 0, 0, 0, 4, 1, 2, 3, 4}
	bin := append([]byte{0xC6, byte(len(body))}, body...)

	var armored bytes.Buffer
	w, err := armor.Encode(&armored, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(bin); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string][]byte{"binary": bin, "armored": armored.Bytes()} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadKeys(data); !errors.Is(err, ErrV5Key) {
				t.Fatalf("ReadKeys: expected ErrV5Key, got %v", err)
			}
		})
	}
	if _, err := ReadArmoredKeys(bytes.NewReader(armored.Bytes())); !errors.Is(err, ErrV5Key) {
		t.Fatalf("ReadArmoredKeys: expected ErrV5Key, got %v", err)
	}
	// A plain garbage input keeps the generic error.
	if _, err := ReadKeys([]byte("not a key")); err == nil || errors.Is(err, ErrV5Key) {
		t.Fatalf("garbage: expected generic error, got %v", err)
	}
}

func TestInspectEntitySubkeys(t *testing.T) {
	rsaCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072, DefaultHash: crypto.SHA256}
	e := newTestEntity(t, rsaCfg)
	sigCfg := &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, DefaultHash: crypto.SHA384}
	if err := e.AddSigningSubkey(sigCfg); err != nil {
		t.Fatal(err)
	}
	shortCfg := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA256, KeyLifetimeSecs: 60}
	if err := e.AddSigningSubkey(shortCfg); err != nil {
		t.Fatal(err)
	}
	// NewEntity adds an encryption subkey first; the two signing subkeys follow.
	if len(e.Subkeys) != 3 {
		t.Fatalf("expected 3 subkeys, got %d", len(e.Subkeys))
	}
	if err := e.Subkeys[1].Revoke(packet.KeyCompromised, "test", nil); err != nil {
		t.Fatal(err)
	}

	info := InspectEntity(pubKeyring(t, e)[0], time.Now().Add(2*time.Minute))
	if len(info.Subkeys) != 3 {
		t.Fatalf("expected 3 subkeys in KeyInfo, got %d", len(info.Subkeys))
	}
	enc, revoked, short := info.Subkeys[0], info.Subkeys[1], info.Subkeys[2]
	if !enc.CanEncrypt || enc.CanSign || enc.Revoked || enc.Expired {
		t.Fatalf("encryption subkey: %+v", enc)
	}
	if revoked.Algorithm != "ecdsa-p384" || !revoked.CanSign || !revoked.Revoked {
		t.Fatalf("revoked signing subkey: %+v", revoked)
	}
	if short.Algorithm != "ed25519" || !short.CanSign || !short.Expired || short.Expires == nil || short.Revoked {
		t.Fatalf("expired signing subkey: %+v", short)
	}
}
