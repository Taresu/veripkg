package main

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/Taresu/veripkg/internal/hasher"
	"github.com/Taresu/veripkg/internal/manifest"
	"github.com/Taresu/veripkg/internal/pgp"
)

// fixture builds a self-contained signed-download scenario in a temp dir:
// an artifact, a SHA256SUMS listing it, a detached signature over the sums,
// and the signer's public key. It returns the paths and a fresh config dir.
type fixture struct {
	dir         string
	config      string
	artifact    string
	sums        string
	sig         string
	keyfile     string
	hash        string
	fingerprint string
}

func newFixtureWithConfig(t *testing.T, cfg *packet.Config) fixture {
	t.Helper()
	dir := t.TempDir()
	keyCfg := cfg
	if keyCfg == nil {
		keyCfg = &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256, DefaultHash: crypto.SHA256}
	}

	artifact := filepath.Join(dir, "app.deb")
	if err := os.WriteFile(artifact, []byte("pretend package bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := hasher.SHA256File(artifact)
	if err != nil {
		t.Fatal(err)
	}

	sums := filepath.Join(dir, "SHA256SUMS")
	sumsContent := h + "  app.deb\n"
	if err := os.WriteFile(sums, []byte(sumsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	e, err := openpgp.NewEntity("Upstream", "", "up@example.com", keyCfg)
	if err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "SHA256SUMS.asc")
	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, []*openpgp.Entity{e}, strings.NewReader(sumsContent), &openpgp.SignParams{Config: keyCfg}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sig, sigBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	keyfile := filepath.Join(dir, "signer.key")
	var keyBuf bytes.Buffer
	if err := e.Serialize(&keyBuf); err != nil { // binary public key
		t.Fatal(err)
	}
	if err := os.WriteFile(keyfile, keyBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	return fixture{dir, t.TempDir(), artifact, sums, sig, keyfile, h, pgp.Fingerprint(e.PrimaryKey.Fingerprint)}
}

func newFixture(t *testing.T) fixture {
	return newFixtureWithConfig(t, nil)
}

// runCLI executes the CLI in-process and returns exit code + stdout.
func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestSignedTierEndToEnd(t *testing.T) {
	f := newFixture(t)

	if code, _, _ := runCLI("trust-key", "--config", f.config, f.keyfile); code != exitVerified {
		t.Fatalf("trust-key exit = %d", code)
	}
	code, out, _ := runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, f.artifact)
	if code != exitVerified {
		t.Fatalf("signed verify exit = %d, out=%s", code, out)
	}
	if !strings.Contains(out, "VERIFIED (signed)") {
		t.Fatalf("expected signed tier, got: %s", out)
	}
}

func TestSignedRefusedWithoutTrust(t *testing.T) {
	f := newFixture(t)
	// Did NOT trust the key. Must refuse, not pass.
	code, out, _ := runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, f.artifact)
	if code != exitRefused {
		t.Fatalf("expected refusal exit %d, got %d (%s)", exitRefused, code, out)
	}
	if !strings.Contains(out, "UNVERIFIED") {
		t.Fatalf("expected UNVERIFIED, got: %s", out)
	}
}

func TestPinnedHashTier(t *testing.T) {
	f := newFixture(t)
	code, out, _ := runCLI("verify", "--hash", f.hash, f.artifact)
	if code != exitVerified || !strings.Contains(out, "VERIFIED (pinned hash)") {
		t.Fatalf("pinned-hash verify: code=%d out=%s", code, out)
	}
}

func TestRefusalNoSource(t *testing.T) {
	f := newFixture(t)
	code, out, _ := runCLI("verify", f.artifact)
	if code != exitRefused || !strings.Contains(out, "UNVERIFIED") {
		t.Fatalf("expected refusal, code=%d out=%s", code, out)
	}
}

// TestIncompleteSignedFlagsAreNamed pins the warning for the two easy mistakes:
// a lone --sums (no --sig) is not an anchor, and with --hash present the lone
// sums file is ignored, so the result must say only --hash was consulted.
func TestIncompleteSignedFlagsAreNamed(t *testing.T) {
	f := newFixture(t)

	// Lone --sums without --sig and no --hash: refusal that names the mistake.
	code, out, _ := runCLI("verify", "--json", "--config", f.config, "--sums", f.sums, f.artifact)
	if code != exitRefused {
		t.Fatalf("lone --sums should refuse, code=%d out=%s", code, out)
	}
	var lone struct {
		Warning string `json:"warning"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(out), &lone); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if !strings.Contains(lone.Reason, "--sums/--sig") {
		t.Fatalf("refusal reason should name the missing --sig, got %q", lone.Reason)
	}

	// Lone --sums with --hash: verifies on the pin, but warns the sums was ignored.
	code, out, _ = runCLI("verify", "--json", "--config", f.config, "--sums", f.sums, "--hash", f.hash, f.artifact)
	if code != exitVerified {
		t.Fatalf("pinned hash should verify, code=%d out=%s", code, out)
	}
	var pinned struct {
		OK      bool   `json:"ok"`
		Warning string `json:"warning"`
	}
	if err := json.Unmarshal([]byte(out), &pinned); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if !pinned.OK || !strings.Contains(pinned.Warning, "verified against --hash only") {
		t.Fatalf("expected warning that only --hash was used, got %+v", pinned)
	}

	// The same mistake surfaces in the human-readable tree as a warn row.
	_, human, _ := runCLI("verify", "--config", f.config, "--sums", f.sums, "--hash", f.hash, f.artifact)
	if !strings.Contains(human, "warn") || !strings.Contains(human, "verified against --hash only") {
		t.Fatalf("human output should show the warning, got:\n%s", human)
	}
}

// TestKeysRejectsPositionalArguments keeps `keys` from silently ignoring a
// stray argument, which would hide a typo such as `keys <fingerprint>`.
func TestKeysRejectsPositionalArguments(t *testing.T) {
	f := newFixture(t)
	code, _, errs := runCLI("keys", "--config", f.config, "extra")
	if code != exitError {
		t.Fatalf("keys with an argument should exit 1, got %d", code)
	}
	if !strings.Contains(errs, "takes no arguments") {
		t.Fatalf("expected a clear error, got %q", errs)
	}
	if code, _, _ := runCLI("keys", "--config", f.config); code != exitVerified {
		t.Fatalf("plain keys should succeed, got %d", code)
	}
}

func TestTamperedFileFailsSigned(t *testing.T) {
	f := newFixture(t)
	runCLI("trust-key", "--config", f.config, f.keyfile)
	if err := os.WriteFile(f.artifact, []byte("tampered!"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, f.artifact)
	if code != exitRefused {
		t.Fatalf("tampered file should refuse, code=%d out=%s", code, out)
	}
}

func TestPinThenRecheckManifest(t *testing.T) {
	f := newFixture(t)
	mani := filepath.Join(f.dir, "veripkg.json")

	code, _, errs := runCLI("pin", "--manifest", mani, "--hash", f.hash, "app", f.artifact)
	if code != exitVerified {
		t.Fatalf("pin exit=%d err=%s", code, errs)
	}
	// Idempotent re-check with no file argument.
	code, out, _ := runCLI("verify", "--manifest", mani, "--config", f.config)
	if code != exitVerified {
		t.Fatalf("manifest recheck exit=%d out=%s", code, out)
	}
	if !strings.Contains(out, "VERIFIED") {
		t.Fatalf("recheck output: %s", out)
	}
}

func TestJSONOutput(t *testing.T) {
	f := newFixture(t)
	code, out, _ := runCLI("verify", "--json", "--hash", f.hash, f.artifact)
	if code != exitVerified {
		t.Fatalf("json verify exit=%d", code)
	}
	if !strings.Contains(out, `"ok": true`) || !strings.Contains(out, `"tier": "VERIFIED (pinned hash)"`) {
		t.Fatalf("unexpected json: %s", out)
	}
}

// TestManifestJSONIsSingleDocument pins the contract that `verify --json` in
// manifest mode emits exactly one JSON document, so an agent can parse stdout
// with a standard decoder regardless of how many entries the manifest holds.
func TestManifestJSONIsSingleDocument(t *testing.T) {
	f := newFixture(t)
	mani := filepath.Join(f.dir, "veripkg.json")

	// Pin two independent entries, both passing on a pinned hash.
	second := filepath.Join(f.dir, "tool.tar.gz")
	if err := os.WriteFile(second, []byte("second payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	h2, err := hasher.SHA256File(second)
	if err != nil {
		t.Fatal(err)
	}
	if code, out, errs := runCLI("pin", "--manifest", mani, "--hash", f.hash, "app", f.artifact); code != exitVerified {
		t.Fatalf("pin app exit=%d out=%s err=%s", code, out, errs)
	}
	if code, out, errs := runCLI("pin", "--manifest", mani, "--hash", h2, "tool", second); code != exitVerified {
		t.Fatalf("pin tool exit=%d out=%s err=%s", code, out, errs)
	}

	code, out, errs := runCLI("verify", "--json", "--manifest", mani, "--config", f.config)
	if code != exitVerified {
		t.Fatalf("manifest recheck exit=%d err=%s", code, errs)
	}

	// A single json.Unmarshal must consume the whole stream; concatenated
	// documents would leave trailing bytes and fail here.
	var rep struct {
		Manifest string `json:"manifest"`
		Entries  []struct {
			Name   string `json:"name"`
			Result struct {
				Tier string `json:"tier"`
				OK   bool   `json:"ok"`
			} `json:"result"`
		} `json:"entries"`
		Errors  []struct{ Name, Error string } `json:"errors"`
		Summary struct {
			Verified int  `json:"verified"`
			Refused  int  `json:"refused"`
			Errors   int  `json:"errors"`
			OK       bool `json:"ok"`
		} `json:"summary"`
	}
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("stdout is not a single JSON document: %v\noutput:\n%s", err, out)
	}
	if dec.More() {
		t.Fatalf("stdout contains more than one JSON document:\n%s", out)
	}
	if len(rep.Entries) != 2 || rep.Summary.Verified != 2 || rep.Summary.Refused != 0 || !rep.Summary.OK {
		t.Fatalf("unexpected manifest report: %+v\noutput:\n%s", rep, out)
	}
	for _, e := range rep.Entries {
		if !e.Result.OK || e.Result.Tier != "VERIFIED (pinned hash)" {
			t.Fatalf("entry %q unexpected: %+v", e.Name, e.Result)
		}
	}
}

// TestManifestJSONReportsRefusalAndErrors checks that a refused entry and an
// unresolvable entry both land in the single document, and that exit codes
// still follow the contract (refusal 2 dominates an operational error 1).
func TestManifestJSONReportsRefusalAndErrors(t *testing.T) {
	f := newFixture(t)
	mani := filepath.Join(f.dir, "veripkg.json")

	m := &manifest.Manifest{Version: 1, Entries: []manifest.Entry{
		{Name: "tampered", File: "app.deb", Hash: strings.Repeat("0", 64), Tier: "VERIFIED (pinned hash)"},
		{Name: "escape", File: "../outside.bin"},
	}}
	if err := manifest.Save(mani, m); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI("verify", "--json", "--manifest", mani, "--config", f.config)
	if code != exitRefused {
		t.Fatalf("expected exitRefused (refusal dominates error), got %d\n%s", code, out)
	}
	var rep struct {
		Entries []struct {
			Name   string `json:"name"`
			Result struct {
				OK bool `json:"ok"`
			} `json:"result"`
		} `json:"entries"`
		Errors  []struct{ Name, Error string } `json:"errors"`
		Summary struct {
			Verified int  `json:"verified"`
			Refused  int  `json:"refused"`
			Errors   int  `json:"errors"`
			OK       bool `json:"ok"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(rep.Entries) != 1 || rep.Entries[0].Result.OK || len(rep.Errors) != 1 || rep.Errors[0].Name != "escape" {
		t.Fatalf("unexpected report: %+v\n%s", rep, out)
	}
	if rep.Summary.Refused != 1 || rep.Summary.Errors != 1 || rep.Summary.OK {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
}

func TestNoSilentDowngradeWhenSignatureFails(t *testing.T) {
	f := newFixture(t)
	mani := filepath.Join(f.dir, "veripkg.json")

	if code, _, errs := runCLI("trust-key", "--config", f.config, f.keyfile); code != exitVerified {
		t.Fatalf("trust-key exit=%d err=%s", code, errs)
	}
	// Pin signed artifact using a custom manifest entry name ("my-app" != "app.deb").
	if code, out, errs := runCLI("pin", "--config", f.config, "--manifest", mani, "--sums", f.sums, "--sig", f.sig, "my-app", f.artifact); code != exitVerified {
		t.Fatalf("signed pin failed: code=%d out=%s err=%s", code, out, errs)
	}

	// Verify CLI flag path with both --sums/--sig and --hash refuses if sig is tampered.
	if err := os.WriteFile(f.sig, []byte("not a valid signature"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, "--hash", f.hash, f.artifact)
	if code != exitRefused || !strings.Contains(out, "UNVERIFIED") {
		t.Fatalf("expected refusal on failed signature even with --hash, got code=%d out=%s", code, out)
	}

	// Rechecking the manifest must also refuse (must NOT silently fall back to pinned hash).
	code, out, _ = runCLI("verify", "--manifest", mani, "--config", f.config)
	if code != exitRefused || !strings.Contains(out, "UNVERIFIED") {
		t.Fatalf("expected manifest refusal on failed signature, got code=%d out=%s", code, out)
	}
}

func TestMinTierSigned(t *testing.T) {
	f := newFixture(t)
	if code, _, errs := runCLI("trust-key", "--config", f.config, f.keyfile); code != exitVerified {
		t.Fatalf("trust-key exit=%d err=%s", code, errs)
	}

	code, out, _ := runCLI("verify", "--min-tier", "signed", "--hash", f.hash, f.artifact)
	if code != exitRefused || !strings.Contains(out, "UNVERIFIED") {
		t.Fatalf("--min-tier signed must refuse pinned hash, got code=%d out=%s", code, out)
	}

	code, out, _ = runCLI("verify", "--min-tier", "signed", "--config", f.config, "--sums", f.sums, "--sig", f.sig, f.artifact)
	if code != exitVerified || !strings.Contains(out, "VERIFIED (signed)") {
		t.Fatalf("--min-tier signed must accept signed verification, got code=%d out=%s", code, out)
	}
}

func TestKeyFingerprintStrictAndUntrust(t *testing.T) {
	f := newFixture(t)
	if code, _, errs := runCLI("trust-key", "--config", f.config, f.keyfile); code != exitVerified {
		t.Fatalf("trust-key exit=%d err=%s", code, errs)
	}

	// Short key ID must be rejected as an operational error.
	shortID := f.fingerprint[len(f.fingerprint)-8:]
	code, _, errs := runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, "--key", shortID, f.artifact)
	if code != exitError {
		t.Fatalf("short key ID should return exitError (%d), got %d (err=%s)", exitError, code, errs)
	}

	// Exact full fingerprint succeeds.
	code, out, _ := runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, "--key", f.fingerprint, f.artifact)
	if code != exitVerified {
		t.Fatalf("full fingerprint failed: code=%d out=%s", code, out)
	}

	// Untrust removes the key and subsequent verification refuses.
	code, _, errs = runCLI("untrust-key", "--config", f.config, f.fingerprint)
	if code != exitVerified {
		t.Fatalf("untrust-key failed: code=%d err=%s", code, errs)
	}
	code, out, _ = runCLI("verify", "--config", f.config, "--sums", f.sums, "--sig", f.sig, f.artifact)
	if code != exitRefused {
		t.Fatalf("verify after untrust-key should refuse, got code=%d out=%s", code, out)
	}
}

func TestTrustKeyRemoteRequiresExpectedFingerprint(t *testing.T) {
	f := newFixture(t)
	code, _, errs := runCLI("trust-key", "--config", f.config, "https://example.com/key.asc")
	if code != exitError || !strings.Contains(errs, "expect-fingerprint") {
		t.Fatalf("expected exitError requiring --expect-fingerprint, got code=%d err=%s", code, errs)
	}
}

func TestManifestRejectsPathTraversal(t *testing.T) {
	f := newFixture(t)
	mani := filepath.Join(f.dir, "veripkg.json")
	m := &manifest.Manifest{
		Version: 1,
		Entries: []manifest.Entry{
			{Name: "escape", File: "../secret.bin", Hash: f.hash, Tier: "VERIFIED (pinned hash)"},
		},
	}
	if err := manifest.Save(mani, m); err != nil {
		t.Fatal(err)
	}

	code, _, errs := runCLI("verify", "--manifest", mani, "--config", f.config)
	if code != exitError || !strings.Contains(errs, "unsafe") {
		t.Fatalf("expected unsafe path error, got code=%d err=%s", code, errs)
	}
}

// TestKeyAcceptsPrimaryFingerprintForSubkeySignature pins the documented --key
// semantics: it matches the signer's PRIMARY key fingerprint, so a signature
// made by a signing subkey is accepted when --key names the primary, and the
// refusal for a wrong fingerprint explains it is the primary that is required.
func TestKeyAcceptsPrimaryFingerprintForSubkeySignature(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "app.deb")
	if err := os.WriteFile(artifact, []byte("subkey signed payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := hasher.SHA256File(artifact)
	if err != nil {
		t.Fatal(err)
	}
	sumsContent := h + "  app.deb\n"
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte(sumsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	e, err := openpgp.NewEntity("Upstream", "", "up@example.com", &packet.Config{
		Algorithm: packet.PubKeyAlgoRSA,
		RSABits:   3072,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AddSigningSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256}); err != nil {
		t.Fatal(err)
	}
	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, []*openpgp.Entity{e}, strings.NewReader(sumsContent), nil); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "SHA256SUMS.asc")
	if err := os.WriteFile(sigPath, sigBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	keyfile := filepath.Join(dir, "signer.key")
	var keyBuf bytes.Buffer
	if err := e.Serialize(&keyBuf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyfile, keyBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := t.TempDir()
	if code, _, errs := runCLI("trust-key", "--config", cfg, keyfile); code != exitVerified {
		t.Fatalf("trust-key failed: code=%d err=%s", code, errs)
	}

	primary := pgp.Fingerprint(e.PrimaryKey.Fingerprint)
	code, out, _ := runCLI("verify", "--json", "--min-tier", "signed", "--key", primary,
		"--config", cfg, "--sums", sumsPath, "--sig", sigPath, artifact)
	if code != exitVerified {
		t.Fatalf("primary fingerprint should accept a subkey signature, code=%d out=%s", code, out)
	}
	var res struct {
		OK             bool   `json:"ok"`
		KeyFingerprint string `json:"key_fingerprint"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if !res.OK || res.KeyFingerprint != primary {
		t.Fatalf("expected signed by primary %s, got %+v", primary, res)
	}

	// A wrong fingerprint refuses, and the reason points at the primary key.
	wrong := strings.Repeat("A", 40)
	code, out, _ = runCLI("verify", "--json", "--key", wrong,
		"--config", cfg, "--sums", sumsPath, "--sig", sigPath, artifact)
	if code != exitRefused {
		t.Fatalf("wrong --key should refuse, code=%d out=%s", code, out)
	}
	var refused struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(out), &refused); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if !strings.Contains(refused.Reason, "primary key") {
		t.Fatalf("refusal should mention the primary key, got %q", refused.Reason)
	}
}

func TestCryptoPolicyAndAlgorithmReporting(t *testing.T) {
	// P-256 passes standard with advisory + alg output, but is refused by strict
	// (without falling back to --hash).
	p256 := newFixtureWithConfig(t, &packet.Config{
		Algorithm:   packet.PubKeyAlgoECDSA,
		Curve:       packet.CurveNistP256,
		DefaultHash: crypto.SHA256,
	})
	if code, _, errs := runCLI("trust-key", "--config", p256.config, p256.keyfile); code != exitVerified {
		t.Fatalf("trust-key failed: code=%d err=%s", code, errs)
	}

	code, out, _ := runCLI("verify", "--config", p256.config, "--sums", p256.sums, "--sig", p256.sig, p256.artifact)
	if code != exitVerified || !strings.Contains(out, "ecdsa-p256 / sha256") || !strings.Contains(out, "note") {
		t.Fatalf("standard p256 verify expected alg+note, got code=%d out=%s", code, out)
	}

	code, out, _ = runCLI("verify", "--json", "--crypto-policy", "strict", "--hash", p256.hash, "--config", p256.config, "--sums", p256.sums, "--sig", p256.sig, p256.artifact)
	if code != exitRefused || !strings.Contains(out, `"ok": false`) || !strings.Contains(out, `"signature_algorithm": "ecdsa-p256"`) {
		t.Fatalf("strict must refuse p256 without --hash fallback and report algorithm, got code=%d out=%s", code, out)
	}

	// P-384 passes strict cleanly without advisory, and pin --crypto-policy strict persists in veripkg.json.
	p384 := newFixtureWithConfig(t, &packet.Config{
		Algorithm:   packet.PubKeyAlgoECDSA,
		Curve:       packet.CurveNistP384,
		DefaultHash: crypto.SHA384,
	})
	if code, _, errs := runCLI("trust-key", "--config", p384.config, p384.keyfile); code != exitVerified {
		t.Fatalf("trust-key p384 failed: code=%d err=%s", code, errs)
	}
	mani := filepath.Join(p384.dir, "veripkg.json")
	code, out, errs := runCLI("pin", "--crypto-policy", "strict", "--manifest", mani, "--config", p384.config, "--sums", p384.sums, "--sig", p384.sig, "app", p384.artifact)
	if code != exitVerified || strings.Contains(out, "note") {
		t.Fatalf("pin strict p384 failed: code=%d out=%s err=%s", code, out, errs)
	}
	m, err := manifest.Load(mani)
	if err != nil || len(m.Entries) != 1 || m.Entries[0].CryptoPolicy != "strict" {
		t.Fatalf("expected persisted crypto_policy=strict, got m=%+v err=%v", m, err)
	}
	code, out, _ = runCLI("verify", "--manifest", mani, "--config", p384.config)
	if code != exitVerified || !strings.Contains(out, "ecdsa-p384 / sha384") {
		t.Fatalf("manifest recheck p384 failed: code=%d out=%s", code, out)
	}

	// Post-quantum RFC 9580 v6 ML-DSA-65+Ed25519 passes --crypto-policy pq; classical fails pq.
	pq := newFixtureWithConfig(t, &packet.Config{
		Algorithm:   packet.PubKeyAlgoMldsa65Ed25519,
		V6Keys:      true,
		DefaultHash: crypto.SHA256,
	})
	if code, _, errs := runCLI("trust-key", "--expect-fingerprint", pq.fingerprint, "--config", pq.config, pq.keyfile); code != exitVerified {
		t.Fatalf("trust-key pq failed: code=%d err=%s", code, errs)
	}
	code, keysOut, _ := runCLI("keys", "--config", pq.config)
	if code != exitVerified || !strings.Contains(keysOut, "mldsa65-ed25519") || !strings.Contains(keysOut, "[PQ]") {
		t.Fatalf("keys output missing PQ algorithm tag: code=%d out=%s", code, keysOut)
	}
	code, out, _ = runCLI("verify", "--json", "--crypto-policy", "pq", "--config", pq.config, "--sums", pq.sums, "--sig", pq.sig, pq.artifact)
	if code != exitVerified || !strings.Contains(out, `"post_quantum": true`) || !strings.Contains(out, `"signature_algorithm": "mldsa65-ed25519"`) {
		t.Fatalf("pq verify failed: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI("verify", "--crypto-policy", "pq", "--config", p384.config, "--sums", p384.sums, "--sig", p384.sig, p384.artifact)
	if code != exitRefused {
		t.Fatalf("expected classical p384 to fail --crypto-policy pq, got code=%d out=%s", code, out)
	}
}

func TestInterspersedFlagsOrder(t *testing.T) {
	f := newFixture(t)
	mani := filepath.Join(f.dir, "veripkg.json")

	// Quickstart order: positional arg BEFORE flags on trust-key, verify, and pin.
	if code, _, errs := runCLI("trust-key", f.keyfile, "--expect-fingerprint", f.fingerprint, "--config", f.config); code != exitVerified {
		t.Fatalf("trust-key positional-first failed: code=%d err=%s", code, errs)
	}
	code, out, errs := runCLI("verify", f.artifact, "--min-tier", "signed", "--key", f.fingerprint, "--config", f.config, "--sums", f.sums, "--sig", f.sig)
	if code != exitVerified || !strings.Contains(out, "VERIFIED (signed)") {
		t.Fatalf("verify positional-first failed: code=%d out=%s err=%s", code, out, errs)
	}
	code, _, errs = runCLI("pin", "my-app", f.artifact, "--manifest", mani, "--config", f.config, "--sums", f.sums, "--sig", f.sig)
	if code != exitVerified {
		t.Fatalf("pin positional-first failed: code=%d err=%s", code, errs)
	}
	code, _, errs = runCLI("keys", "--config", f.config)
	if code != exitVerified {
		t.Fatalf("keys failed: code=%d err=%s", code, errs)
	}
}

func TestDiagnosticsForWeakHashAndUntrustedIssuer(t *testing.T) {
	// MD5 digest with trusted RSA-3072 key must report weak algorithm and NOT suggest trust-key.
	rsaCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072, DefaultHash: crypto.SHA256}
	dir := t.TempDir()
	cfgDir := t.TempDir()
	artifact := filepath.Join(dir, "app.deb")
	if err := os.WriteFile(artifact, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := hasher.SHA256File(artifact)
	if err != nil {
		t.Fatal(err)
	}
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	sumsText := h + "  app.deb\n"
	if err := os.WriteFile(sumsPath, []byte(sumsText), 0o644); err != nil {
		t.Fatal(err)
	}

	e, err := openpgp.NewEntity("Signer", "", "signer@example.com", rsaCfg)
	if err != nil {
		t.Fatal(err)
	}
	var pubBuf bytes.Buffer
	if err := e.Serialize(&pubBuf); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(keyPath, pubBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI("trust-key", "--config", cfgDir, keyPath); code != exitVerified {
		t.Fatalf("trust-key failed: code=%d err=%s", code, errs)
	}

	// go-crypto cannot sign with MD5, so hand-build a v4 signature packet that
	// names MD5 (hash id 1) and the trusted key as issuer.
	md5Body := []byte{4, 0, 1, 1, 0, 0, 0, 10, 9, 16}
	var idBytes [8]byte
	binary.BigEndian.PutUint64(idBytes[:], e.PrimaryKey.KeyId)
	md5Body = append(md5Body, idBytes[:]...)
	md5Body = append(md5Body, 0, 0, 0, 8, 0x80)
	var md5Buf bytes.Buffer
	md5Buf.Write(append([]byte{0x88, byte(len(md5Body))}, md5Body...))
	md5SigPath := filepath.Join(dir, "SHA256SUMS.md5.sig")
	if err := os.WriteFile(md5SigPath, md5Buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI("verify", "--json", "--config", cfgDir, "--sums", sumsPath, "--sig", md5SigPath, artifact)
	if code != exitRefused || !strings.Contains(out, "weak algorithm") || strings.Contains(out, "trust-key") {
		t.Fatalf("MD5 verify expected weak algorithm without trust-key hint, got code=%d out=%s", code, out)
	}

	// Untrusted issuer must refuse cleanly without inviting agents to run trust-key.
	untrustedSig := filepath.Join(dir, "SHA256SUMS.valid.sig")
	var validSigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&validSigBuf, []*openpgp.Entity{e}, strings.NewReader(sumsText), &openpgp.SignParams{Config: rsaCfg}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(untrustedSig, validSigBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	otherEntity, err := openpgp.NewEntity("Other", "", "other@example.com", rsaCfg)
	if err != nil {
		t.Fatal(err)
	}
	var otherBuf bytes.Buffer
	if err := otherEntity.Serialize(&otherBuf); err != nil {
		t.Fatal(err)
	}
	otherKeyPath := filepath.Join(dir, "other.pub")
	if err := os.WriteFile(otherKeyPath, otherBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	otherCfg := t.TempDir()
	if code, _, errs := runCLI("trust-key", "--config", otherCfg, otherKeyPath); code != exitVerified {
		t.Fatalf("trust-key other failed: code=%d err=%s", code, errs)
	}
	code, out, _ = runCLI("verify", "--json", "--config", otherCfg, "--sums", sumsPath, "--sig", untrustedSig, artifact)
	if code != exitRefused || strings.Contains(out, "trust-key") {
		t.Fatalf("untrusted issuer expected exit 2 without trust-key hint, got code=%d out=%s", code, out)
	}
}

func TestKeysListsSubkeysWithStatus(t *testing.T) {
	rsaCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072, DefaultHash: crypto.SHA256}
	e, err := openpgp.NewEntity("Signer", "", "signer@example.com", rsaCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AddSigningSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, DefaultHash: crypto.SHA384}); err != nil {
		t.Fatal(err)
	}
	signing := &e.Subkeys[len(e.Subkeys)-1]
	if err := signing.Revoke(packet.KeyCompromised, "test", nil); err != nil {
		t.Fatal(err)
	}
	var pubBuf bytes.Buffer
	if err := e.Serialize(&pubBuf); err != nil {
		t.Fatal(err)
	}
	dir, cfgDir := t.TempDir(), t.TempDir()
	keyPath := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(keyPath, pubBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI("trust-key", "--config", cfgDir, keyPath); code != exitVerified {
		t.Fatalf("trust-key failed: code=%d err=%s", code, errs)
	}

	code, out, errs := runCLI("keys", "--config", cfgDir)
	if code != exitVerified {
		t.Fatalf("keys failed: code=%d err=%s", code, errs)
	}
	subFpr := pgp.Fingerprint(signing.PublicKey.Fingerprint)
	var subLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, subFpr) {
			subLine = line
		}
	}
	for _, want := range []string{"└ sub", "[ecdsa-p384]", "(sign)", "[REVOKED]"} {
		if !strings.Contains(subLine, want) {
			t.Fatalf("subkey line missing %q: %q\nfull output:\n%s", want, subLine, out)
		}
	}
}

func TestStrictPolicyRequiresSignedUnlessMinTierExplicit(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "app.tar.gz")
	if err := os.WriteFile(artifact, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := hasher.SHA256File(artifact)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"--hash", h}, exitVerified},
		{[]string{"--crypto-policy", "standard", "--hash", h}, exitVerified},
		{[]string{"--crypto-policy", "strict", "--hash", h}, exitRefused},
		{[]string{"--crypto-policy", "pq", "--hash", h}, exitRefused},
		{[]string{"--crypto-policy", "strict", "--min-tier", "pinned", "--hash", h}, exitVerified},
		{[]string{"--crypto-policy", "pq", "--min-tier", "pinned", "--hash", h}, exitVerified},
	}
	for _, tc := range cases {
		args := append([]string{"verify", "--json", "--config", t.TempDir()}, tc.args...)
		args = append(args, artifact)
		code, out, errs := runCLI(args...)
		if code != tc.want {
			t.Fatalf("%v: code=%d want %d out=%s err=%s", tc.args, code, tc.want, out, errs)
		}
		if code == exitRefused && !strings.Contains(out, "requires a signed result") {
			t.Fatalf("%v: missing policy reason: %s", tc.args, out)
		}
	}

	// pin follows the same rule, and the manifest re-check honors the CLI flags.
	mani := filepath.Join(dir, "veripkg.json")
	cfg := t.TempDir()
	if code, out, _ := runCLI("pin", "--config", cfg, "--manifest", mani, "--crypto-policy", "strict", "--hash", h, "app", artifact); code != exitRefused {
		t.Fatalf("pin strict without explicit min-tier: code=%d out=%s", code, out)
	}
	if code, out, errs := runCLI("pin", "--config", cfg, "--manifest", mani, "--hash", h, "app", artifact); code != exitVerified {
		t.Fatalf("pin standard: code=%d out=%s err=%s", code, out, errs)
	}
	if code, out, _ := runCLI("verify", "--config", cfg, "--manifest", mani); code != exitVerified {
		t.Fatalf("recheck standard: code=%d out=%s", code, out)
	}
	if code, out, _ := runCLI("verify", "--config", cfg, "--manifest", mani, "--crypto-policy", "strict"); code != exitRefused {
		t.Fatalf("recheck strict: code=%d out=%s", code, out)
	}
	if code, out, _ := runCLI("verify", "--config", cfg, "--manifest", mani, "--crypto-policy", "strict", "--min-tier", "pinned"); code != exitVerified {
		t.Fatalf("recheck strict with explicit pinned: code=%d out=%s", code, out)
	}
}
