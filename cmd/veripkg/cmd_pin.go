package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/Taresu/veripkg/internal/manifest"
	"github.com/Taresu/veripkg/internal/verify"
)

// cmdPin verifies a file and, only if it passes, records it in the manifest so
// it can be re-checked later with a bare `veripkg verify`. Pinning a file that
// does not verify is refused, so the manifest only ever holds trusted entries.
func cmdPin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		sums         = fs.String("sums", "", "URL/path to SHA256SUMS")
		sig          = fs.String("sig", "", "URL/path to the detached signature over the sums")
		key          = fs.String("key", "", "require this signer primary-key full fingerprint (40/64 hex chars)")
		hash         = fs.String("hash", "", "expected sha256 hex (pinned-hash tier)")
		sumsName     = fs.String("name", "", "name to look up in the sums file (default: file's base name)")
		minTier      = fs.String("min-tier", "pinned", "minimum required trust tier (signed or pinned)")
		cryptoPolicy = fs.String("crypto-policy", "standard", "minimum signature crypto policy (standard, strict, or pq)")
		allowHTTP    = fs.Bool("allow-http", false, "allow insecure http:// URLs when fetching sums/sig")
		config       = fs.String("config", keystoreDefault(), "config directory for trusted keys")
		manifile     = fs.String("manifest", manifest.DefaultName, "manifest path to write")
		asJSON       = fs.Bool("json", false, "machine-readable JSON output")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: veripkg pin <name> <file> [--sums URL --sig URL | --hash HEX]\n\n")
		fs.PrintDefaults()
	}
	if err := parseInterspersed(fs, args); err != nil {
		return exitError
	}
	if fs.NArg() != 2 {
		return errf(stderr, "pin requires <name> and <file>")
	}
	name, file := fs.Arg(0), fs.Arg(1)

	minT, err := verify.ParseTier(*minTier)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	policy, err := verify.ParseCryptoPolicy(*cryptoPolicy)
	if err != nil {
		return errf(stderr, "%v", err)
	}

	r, err := verifyOne(context.Background(), verifyInput{
		file: file, name: *sumsName, sumsRef: *sums, sigRef: *sig,
		keyReq: *key, hash: *hash, minTier: minT, minTierSet: flagWasSet(fs, "min-tier"), cryptoPolicy: policy,
		allowHTTP: *allowHTTP, configDir: *config,
	})
	if err != nil {
		return errf(stderr, "%v", err)
	}
	code := report(stdout, r, *asJSON)
	if !r.Tier.OK() {
		pErr := newPalette(stderr)
		fmt.Fprintln(stderr, pErr.boldRed("✗ refusing to pin: verification did not pass"))
		return code
	}

	m, err := manifest.Load(*manifile)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	// Store the file path relative to the manifest when possible, for portability.
	stored := file
	if rel, rerr := filepath.Rel(filepath.Dir(*manifile), file); rerr == nil {
		stored = rel
	}
	storedPolicy := ""
	if policy > verify.PolicyStandard {
		storedPolicy = policy.String()
	}
	m.Upsert(manifest.Entry{
		Name: name, File: stored, SumsName: *sumsName, Hash: r.ExpectedHash,
		SumsURL: *sums, SigURL: *sig, KeyFingerprint: r.KeyFingerprint,
		Tier: r.Tier.String(), CryptoPolicy: storedPolicy,
	})
	if err := manifest.Save(*manifile, m); err != nil {
		return errf(stderr, "%v", err)
	}
	if !*asJSON {
		pOut := newPalette(stdout)
		fmt.Fprintf(stdout, "%s pinned %q to %s\n", pOut.boldGreen("✓"), name, *manifile)
	}
	return exitVerified
}
