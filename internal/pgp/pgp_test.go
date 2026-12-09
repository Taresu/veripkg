package pgp

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// newTestEntity creates an in-memory signing keypair.
func newTestEntity(t *testing.T) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Test Signer", "veripkg test", "signer@example.com", nil)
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

func signDetached(t *testing.T, e *openpgp.Entity, msg []byte) []byte {
	t.Helper()
	var sig bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sig, e, bytes.NewReader(msg), nil); err != nil {
		t.Fatal(err)
	}
	return sig.Bytes()
}

func TestVerifyDetachedGood(t *testing.T) {
	e := newTestEntity(t)
	kr := pubKeyring(t, e)
	msg := []byte("SHA256SUMS content\n")
	sig := signDetached(t, e, msg)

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
	e := newTestEntity(t)
	kr := pubKeyring(t, e)
	sig := signDetached(t, e, []byte("original\n"))

	if _, err := VerifyDetached(kr, []byte("tampered\n"), sig); err == nil {
		t.Fatal("expected failure for tampered content")
	}
}

func TestVerifyDetachedWrongKey(t *testing.T) {
	signer := newTestEntity(t)
	other := newTestEntity(t)
	msg := []byte("data\n")
	sig := signDetached(t, signer, msg)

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
// the primary, and must report the PRIMARY fingerprint — that's the identity a
// user trusts with `trust-key` and requires via `--key`.
func TestVerifyDetachedSubkeySignature(t *testing.T) {
	e := newTestEntity(t)
	if err := e.AddSigningSubkey(nil); err != nil {
		t.Fatal(err)
	}

	// Sanity: ArmoredDetachSign will pick a signing subkey over the primary, so
	// confirm the chosen signing key is actually a subkey (different key id).
	sk, ok := e.SigningKey(time.Now())
	if !ok {
		t.Fatal("no signing key selected")
	}
	if sk.PublicKey.KeyId == e.PrimaryKey.KeyId {
		t.Fatal("expected signing to use a subkey, but the primary was selected")
	}

	kr := pubKeyring(t, e)
	msg := []byte("SHA256SUMS content signed by a subkey\n")
	sig := signDetached(t, e, msg)

	fpr, err := VerifyDetached(kr, msg, sig)
	if err != nil {
		t.Fatalf("subkey signature should verify: %v", err)
	}
	if want := Fingerprint(e.PrimaryKey.Fingerprint); fpr != want {
		t.Fatalf("fingerprint = %q, want primary %q", fpr, want)
	}
}

func TestVerifyDetachedPreservesRevokedKeyError(t *testing.T) {
	e := newTestEntity(t)
	msg := []byte("SHA256SUMS content\n")
	sig := signDetached(t, e, msg)

	if err := e.RevokeKey(packet.KeyCompromised, "compromised in test", nil); err != nil {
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
	e, err := openpgp.NewEntity("Expired", "", "expired@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("SHA256SUMS content\n")
	var sig bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sig, e, bytes.NewReader(msg), cfg); err != nil {
		t.Fatal(err)
	}

	kr := pubKeyring(t, e)
	_, err = VerifyDetached(kr, msg, sig.Bytes())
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
		Time:            func() time.Time { return past },
		KeyLifetimeSecs: 60,
	}
	e, err := openpgp.NewEntity("Alice", "test", "alice@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	info := InspectEntity(e, time.Now())
	if info.Fingerprint != Fingerprint(e.PrimaryKey.Fingerprint) {
		t.Fatalf("unexpected fingerprint %q", info.Fingerprint)
	}
	if len(info.UserIDs) != 1 || !strings.Contains(info.UserIDs[0], "alice@example.com") {
		t.Fatalf("unexpected UserIDs: %v", info.UserIDs)
	}
	if info.Expires == nil || !info.Expired || info.Revoked {
		t.Fatalf("unexpected expiry/revocation status: %+v", info)
	}
}
