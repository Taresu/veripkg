package keystore

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/Taresu/veripkg/internal/pgp"
)

func testPubKey(t *testing.T) ([]byte, string) {
	t.Helper()
	e, err := openpgp.NewEntity("K", "", "k@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), pgp.Fingerprint(e.PrimaryKey.Fingerprint)
}

func TestTrustAndLoad(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, fpr := testPubKey(t)

	if s.IsTrusted(fpr) {
		t.Fatal("key should not be trusted before adding")
	}
	added, err := s.Trust(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0] != fpr {
		t.Fatalf("Trust added %v, want [%s]", added, fpr)
	}
	if !s.IsTrusted(fpr) {
		t.Fatal("key should be trusted after adding")
	}

	// Reopen to confirm persistence, and confirm the keyring round-trips.
	s2, err := Open(dirOf(t, s))
	if err != nil {
		t.Fatal(err)
	}
	kr, err := s2.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	if len(kr) != 1 {
		t.Fatalf("keyring has %d keys, want 1", len(kr))
	}
	if got := pgp.Fingerprint(kr[0].PrimaryKey.Fingerprint); got != fpr {
		t.Fatalf("persisted fingerprint = %s, want %s", got, fpr)
	}

	trusted, err := s2.Trusted()
	if err != nil {
		t.Fatal(err)
	}
	if len(trusted) != 1 || trusted[0] != fpr {
		t.Fatalf("Trusted() = %v, want [%s]", trusted, fpr)
	}
}

func TestTrustBadInput(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Trust([]byte("not a key")); err == nil {
		t.Fatal("expected error for junk input")
	}
}

func TestIsTrustedRejectsPathTraversal(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s.IsTrusted("../foo") || s.IsTrusted("SHORT") {
		t.Fatal("IsTrusted must reject non-fingerprint inputs")
	}
}

func TestTrustWithOptionsMultiAndExpect(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k1, fpr1 := testPubKey(t)
	k2, fpr2 := testPubKey(t)
	bundle := append(append([]byte{}, k1...), k2...)

	if _, err := s.TrustWithOptions(bundle, TrustOptions{}); err == nil || !strings.Contains(err.Error(), "multiple") && !strings.Contains(err.Error(), "contains 2 keys") {
		t.Fatalf("expected multi-key refusal, got %v", err)
	}

	if _, err := s.TrustWithOptions(bundle, TrustOptions{ExpectFingerprint: strings.Repeat("0", 40)}); err == nil {
		t.Fatal("expected mismatch error for unknown expected fingerprint")
	}

	res, err := s.TrustWithOptions(bundle, TrustOptions{ExpectFingerprint: fpr2})
	if err != nil || len(res) != 1 || res[0].Info.Fingerprint != fpr2 {
		t.Fatalf("expected only %s to be imported, got res=%+v err=%v", fpr2, res, err)
	}
	if s.IsTrusted(fpr1) || !s.IsTrusted(fpr2) {
		t.Fatalf("unexpected store contents: fpr1=%v fpr2=%v", s.IsTrusted(fpr1), s.IsTrusted(fpr2))
	}
}

func TestTrustRevokedExpiredAndRemove(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Expired key refused.
	past := time.Now().Add(-2 * time.Hour)
	expEntity, err := openpgp.NewEntity("Exp", "", "exp@example.com", &packet.Config{
		Time:            func() time.Time { return past },
		KeyLifetimeSecs: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	var expBuf bytes.Buffer
	if err := expEntity.Serialize(&expBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TrustWithOptions(expBuf.Bytes(), TrustOptions{}); err == nil {
		t.Fatal("expected expired key to be refused")
	}

	// Valid key trusted, then revoked certificate updates the store.
	e, err := openpgp.NewEntity("Rev", "", "rev@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	fpr := pgp.Fingerprint(e.PrimaryKey.Fingerprint)
	var validBuf bytes.Buffer
	if err := e.Serialize(&validBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TrustWithOptions(validBuf.Bytes(), TrustOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := e.Revoke(packet.KeyCompromised, "compromised", nil); err != nil {
		t.Fatal(err)
	}
	var revBuf bytes.Buffer
	if err := e.Serialize(&revBuf); err != nil {
		t.Fatal(err)
	}
	res, err := s.TrustWithOptions(revBuf.Bytes(), TrustOptions{})
	if err != nil {
		t.Fatalf("updating already-trusted key with revocation failed: %v", err)
	}
	if len(res) != 1 || !res[0].RevocationRecorded {
		t.Fatalf("expected RevocationRecorded=true, got %+v", res)
	}

	// A brand-new revoked key must be refused.
	s2, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.TrustWithOptions(revBuf.Bytes(), TrustOptions{}); err == nil {
		t.Fatal("expected brand-new revoked key to be refused")
	}

	// Inspect and Remove on s.
	infos, err := s.Inspect()
	if err != nil || len(infos) != 1 || !infos[0].Revoked {
		t.Fatalf("Inspect = %+v, err=%v", infos, err)
	}
	if err := s.Remove(fpr); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	if s.IsTrusted(fpr) {
		t.Fatal("key should be removed")
	}
	if err := s.Remove(fpr); err == nil {
		t.Fatal("expected error removing absent key")
	}
}

func TestTrustV6PostQuantumKey(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e, err := openpgp.NewEntity("PQ", "", "pq@example.com", &packet.Config{
		Algorithm: packet.PubKeyAlgoMldsa65Ed25519,
		V6Keys:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	fpr := pgp.Fingerprint(e.PrimaryKey.Fingerprint)
	if len(fpr) != 64 {
		t.Fatalf("expected 64-char v6 fingerprint, got %d (%q)", len(fpr), fpr)
	}

	res, err := s.TrustWithOptions(buf.Bytes(), TrustOptions{ExpectFingerprint: fpr})
	if err != nil {
		t.Fatalf("TrustWithOptions v6 PQC failed: %v", err)
	}
	if len(res) != 1 || res[0].Info.Algorithm != "mldsa65-ed25519" || !res[0].Info.PostQuantum {
		t.Fatalf("unexpected v6 PQC TrustResult: %+v", res)
	}

	infos, err := s.Inspect()
	if err != nil || len(infos) != 1 || infos[0].Fingerprint != fpr || !infos[0].PostQuantum {
		t.Fatalf("Inspect v6 PQC = %+v, err=%v", infos, err)
	}
}

// dirOf recovers the parent config dir from a store (keys live under dir/keys).
func dirOf(t *testing.T, s *Store) string {
	t.Helper()
	return s.dir[:len(s.dir)-len("/keys")]
}
