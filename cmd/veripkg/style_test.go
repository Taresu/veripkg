package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Taresu/veripkg/internal/verify"
)

func TestPaletteBufferAndEnvOverrides(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("FORCE_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	var buf bytes.Buffer
	if newPalette(&buf).color {
		t.Fatal("expected non-TTY bytes.Buffer to disable color by default")
	}

	t.Setenv("CLICOLOR_FORCE", "1")
	if !newPalette(&buf).color {
		t.Fatal("expected CLICOLOR_FORCE=1 to enable color")
	}

	t.Setenv("NO_COLOR", "1")
	if newPalette(&buf).color {
		t.Fatal("expected NO_COLOR=1 to override CLICOLOR_FORCE")
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if newPalette(&buf).color {
		t.Fatal("expected TERM=dumb to disable color")
	}
}

func TestReportTreeFormattingAndJSONPurity(t *testing.T) {
	res := verify.Result{
		Tier:               verify.TierSigned,
		File:               "app-1.0.0.tar.gz",
		ActualHash:         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		ExpectedHash:       "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		KeyFingerprint:     "C874011F0AB405110D02105534365D9472D7468F",
		SignatureAlgorithm: "rsa-4096",
		HashAlgorithm:      "sha256",
		Reason:             "matched signed sums (key C874011F0AB405110D02105534365D9472D7468F)",
	}

	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "1")

	// JSON output must remain valid JSON with zero ANSI escapes even when color is forced.
	var jsonOut bytes.Buffer
	if code := report(&jsonOut, res, true); code != exitVerified {
		t.Fatalf("json report exit = %d", code)
	}
	if strings.Contains(jsonOut.String(), "\x1b[") {
		t.Fatalf("json output contained ANSI escapes: %q", jsonOut.String())
	}
	var parsed resultJSON
	if err := json.Unmarshal(jsonOut.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if !parsed.OK || parsed.Tier != "VERIFIED (signed)" {
		t.Fatalf("unexpected parsed json: %+v", parsed)
	}

	// Human output without color uses structured tree connectors.
	t.Setenv("CLICOLOR_FORCE", "")
	var humanOut bytes.Buffer
	if code := report(&humanOut, res, false); code != exitVerified {
		t.Fatalf("human report exit = %d", code)
	}
	got := humanOut.String()
	for _, want := range []string{"✓ VERIFIED (signed)", "app-1.0.0.tar.gz", "├─ reason", "├─ sha256", "├─ key", "└─ alg     rsa-4096 / sha256"} {
		if !strings.Contains(got, want) {
			t.Errorf("human output missing %q:\n%s", want, got)
		}
	}
}
