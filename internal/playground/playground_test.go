package playground

import (
	"strings"
	"testing"

	"github.com/Taresu/veripkg/internal/verify"
)

func verifyFromPreset(p Preset) VerifyResponse {
	return Verify(VerifyRequest{
		FileName:         p.FileName,
		FileBytes:        []byte(p.FileContent),
		SumsText:         p.SumsText,
		SigText:          p.SigText,
		PublicKeyArmored: p.PublicKeyArmored,
		TrustKey:         p.TrustKey,
		PinnedHash:       p.PinnedHash,
		MinTier:          p.MinTier,
		CryptoPolicy:     p.CryptoPolicy,
	})
}

func presetMap(t *testing.T) map[string]Preset {
	t.Helper()
	presets, err := GeneratePresets()
	if err != nil {
		t.Fatalf("GeneratePresets failed: %v", err)
	}
	if len(presets) != 6 {
		t.Fatalf("got %d presets, want 6", len(presets))
	}
	m := make(map[string]Preset, len(presets))
	for _, p := range presets {
		m[p.ID] = p
	}
	return m
}

func TestPresetsBaselineOutcomes(t *testing.T) {
	m := presetMap(t)

	// 1. signed-p384 passes standard & strict (exit 0), fails pq (exit 2).
	p384 := m["signed-p384"]
	r384 := verifyFromPreset(p384)
	if r384.ExitCode != 0 || r384.Result.Tier != verify.TierSigned {
		t.Fatalf("signed-p384 failed: exit=%d tier=%s reason=%s", r384.ExitCode, r384.Result.Tier, r384.Result.Reason)
	}
	if r384.Result.SignatureAlgorithm != "ecdsa-p384" || r384.Result.HashAlgorithm != "sha384" || r384.Result.PostQuantum {
		t.Fatalf("unexpected p384 metadata: %+v", r384.Result)
	}
	p384PQ := p384
	p384PQ.CryptoPolicy = "pq"
	if r := verifyFromPreset(p384PQ); r.ExitCode != 2 || r.Result.Tier != verify.TierUnverified {
		t.Fatalf("expected p384 under pq to refuse (exit 2), got exit=%d tier=%s", r.ExitCode, r.Result.Tier)
	}

	// 2. ed25519-advisory passes standard with advisory, refuses strict even with matching --hash.
	ed := m["ed25519-advisory"]
	red := verifyFromPreset(ed)
	if red.ExitCode != 0 || red.Result.Tier != verify.TierSigned || red.Result.SignatureAlgorithm != "ed25519" || red.Result.CryptoAdvisory == "" {
		t.Fatalf("ed25519 standard unexpected: exit=%d res=%+v", red.ExitCode, red.Result)
	}
	edStrict := ed
	edStrict.CryptoPolicy = "strict"
	if r := verifyFromPreset(edStrict); r.ExitCode != 2 || r.Result.Tier != verify.TierUnverified {
		t.Fatalf("expected ed25519 strict to refuse without --hash fallback, got exit=%d tier=%s reason=%s", r.ExitCode, r.Result.Tier, r.Result.Reason)
	}

	// 3. pq-mldsa passes pq with post_quantum=true.
	pq := m["pq-mldsa"]
	rpq := verifyFromPreset(pq)
	if rpq.ExitCode != 0 || rpq.Result.Tier != verify.TierSigned || !rpq.Result.PostQuantum || rpq.Result.SignatureAlgorithm != "mldsa65-ed25519" {
		t.Fatalf("pq-mldsa unexpected: exit=%d res=%+v", rpq.ExitCode, rpq.Result)
	}

	// 4. weak-sha1 rejected with weak algorithm.
	sha1P := m["weak-sha1"]
	rsha1 := verifyFromPreset(sha1P)
	if rsha1.ExitCode != 2 || rsha1.Result.Tier != verify.TierUnverified || !strings.Contains(rsha1.Result.Reason, "weak algorithm") {
		t.Fatalf("weak-sha1 unexpected: exit=%d reason=%s", rsha1.ExitCode, rsha1.Result.Reason)
	}

	// 5. revoked-key refused with REVOKED even though PinnedHash matches.
	rev := m["revoked-key"]
	rrev := verifyFromPreset(rev)
	if rrev.ExitCode != 2 || rrev.Result.Tier != verify.TierUnverified || !strings.Contains(rrev.Result.Reason, "REVOKED") {
		t.Fatalf("revoked-key unexpected: exit=%d reason=%s", rrev.ExitCode, rrev.Result.Reason)
	}

	// 6. same-page unsigned sums refused (exit 2).
	sp := m["same-page"]
	rsp := verifyFromPreset(sp)
	if rsp.ExitCode != 2 || rsp.Result.Tier != verify.TierUnverified {
		t.Fatalf("same-page unexpected: exit=%d tier=%s", rsp.ExitCode, rsp.Result.Tier)
	}
}

// TestExplicitPinnedMinTierMatchesCLI pins the rule that `--crypto-policy strict`
// with an explicitly passed `--min-tier pinned` accepts a hash-only result. The
// CLI honors this via flagWasSet; the Live Verifier must agree so the browser
// does not refuse what the CLI accepts.
func TestExplicitPinnedMinTierMatchesCLI(t *testing.T) {
	content := "payload"
	pin := sha256Hex([]byte(content))
	base := VerifyRequest{
		FileName:     "app.bin",
		FileText:     content,
		PinnedHash:   pin,
		MinTier:      "pinned",
		CryptoPolicy: "strict",
	}

	// Implicit pinned (default, not passed): strict refuses a hash-only result.
	if r := Verify(base); r.ExitCode != 2 || r.Result.Tier != verify.TierUnverified {
		t.Fatalf("implicit pinned under strict should refuse, got exit=%d tier=%s", r.ExitCode, r.Result.Tier)
	}

	// Explicit pinned: strict accepts the pinned hash, matching the CLI.
	explicit := base
	explicit.MinTierSet = true
	r := Verify(explicit)
	if r.ExitCode != 0 || r.Result.Tier != verify.TierPinnedHash {
		t.Fatalf("explicit pinned under strict should verify, got exit=%d tier=%s reason=%s", r.ExitCode, r.Result.Tier, r.Result.Reason)
	}
	if !strings.Contains(r.Command, "--min-tier pinned") {
		t.Fatalf("command preview should show the explicit --min-tier pinned, got %q", r.Command)
	}
}

// TestLoneSumsMatchesCLIWarning checks the playground mirrors the CLI: a sums
// file without a signature is never treated as an anchor, and with a pin it
// warns that only the pin was used.
func TestLoneSumsMatchesCLIWarning(t *testing.T) {
	content := "payload"
	pin := sha256Hex([]byte(content))

	lone := Verify(VerifyRequest{FileName: "a.bin", FileText: content, SumsText: pin + "  a.bin\n"})
	if lone.ExitCode != 2 || !strings.Contains(lone.Result.Reason, "--sums/--sig") {
		t.Fatalf("lone sums should refuse naming --sig, got exit=%d reason=%q", lone.ExitCode, lone.Result.Reason)
	}

	withPin := Verify(VerifyRequest{FileName: "a.bin", FileText: content, SumsText: pin + "  a.bin\n", PinnedHash: pin})
	if withPin.ExitCode != 0 || !strings.Contains(withPin.Result.Warning, "verified against --hash only") {
		t.Fatalf("expected pin-only warning, got exit=%d warning=%q", withPin.ExitCode, withPin.Result.Warning)
	}
}

func TestTamperAndNoTrustRefusals(t *testing.T) {
	m := presetMap(t)
	base := m["signed-p384"]

	tampered := base
	tampered.FileContent += " "
	if r := verifyFromPreset(tampered); r.ExitCode != 2 || r.Result.Tier != verify.TierUnverified {
		t.Fatalf("expected 1-byte file tamper to refuse, got exit=%d reason=%s", r.ExitCode, r.Result.Reason)
	}

	untrusted := base
	untrusted.TrustKey = false
	if r := verifyFromPreset(untrusted); r.ExitCode != 2 || r.Result.Tier != verify.TierUnverified {
		t.Fatalf("expected TrustKey=false to refuse (no TOFU), got exit=%d reason=%s", r.ExitCode, r.Result.Reason)
	}

	badPolicy := base
	badPolicy.CryptoPolicy = "invalid"
	if r := verifyFromPreset(badPolicy); r.ExitCode != 1 || r.Error == "" {
		t.Fatalf("expected invalid policy to return operational exit 1, got %+v", r)
	}
}

func TestInspectKeyValidAndRevoked(t *testing.T) {
	m := presetMap(t)

	validInfos, err := InspectKey(m["pq-mldsa"].PublicKeyArmored)
	if err != nil || len(validInfos) != 1 || !validInfos[0].PostQuantum || validInfos[0].Revoked {
		t.Fatalf("unexpected valid key info: %+v err=%v", validInfos, err)
	}

	revInfos, err := InspectKey(m["revoked-key"].PublicKeyArmored)
	if err != nil || len(revInfos) != 1 || !revInfos[0].Revoked {
		t.Fatalf("expected revoked=true for revoked-key preset, got %+v err=%v", revInfos, err)
	}
}
