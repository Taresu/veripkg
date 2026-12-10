package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/Taresu/veripkg/internal/manifest"
	"github.com/Taresu/veripkg/internal/verify"
)

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		sums         = fs.String("sums", "", "URL/path to SHA256SUMS (with -sig, enables signed verification)")
		sig          = fs.String("sig", "", "URL/path to the detached signature over the sums file")
		key          = fs.String("key", "", "require this signing-key full fingerprint (40/64 hex chars)")
		hash         = fs.String("hash", "", "expected sha256 hex (pinned-hash tier)")
		name         = fs.String("name", "", "name to look up in the sums file (default: file's base name)")
		minTier      = fs.String("min-tier", "pinned", "minimum required trust tier (signed or pinned)")
		cryptoPolicy = fs.String("crypto-policy", "standard", "minimum signature crypto policy (standard, strict, or pq)")
		allowHTTP    = fs.Bool("allow-http", false, "allow insecure http:// URLs when fetching sums/sig")
		config       = fs.String("config", keystoreDefault(), "config directory for trusted keys")
		manifile     = fs.String("manifest", manifest.DefaultName, "manifest path for no-argument re-check")
		asJSON       = fs.Bool("json", false, "machine-readable JSON output")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: veripkg verify <file> [options]\n"+
			"   or: veripkg verify            (re-check every entry in the manifest)\n\n")
		fs.PrintDefaults()
	}
	if err := parseInterspersed(fs, args); err != nil {
		return exitError
	}

	minT, err := verify.ParseTier(*minTier)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	minSet := flagWasSet(fs, "min-tier")
	policy, err := verify.ParseCryptoPolicy(*cryptoPolicy)
	if err != nil {
		return errf(stderr, "%v", err)
	}

	// No file argument → re-check the manifest (idempotent).
	if fs.NArg() == 0 {
		return recheckManifest(*manifile, *config, minT, minSet, policy, *allowHTTP, *asJSON, stdout, stderr)
	}
	if fs.NArg() > 1 {
		return errf(stderr, "verify takes at most one file (got %d)", fs.NArg())
	}

	in := verifyInput{
		file:         fs.Arg(0),
		name:         *name,
		sumsRef:      *sums,
		sigRef:       *sig,
		keyReq:       *key,
		hash:         *hash,
		minTier:      minT,
		minTierSet:   minSet,
		cryptoPolicy: policy,
		allowHTTP:    *allowHTTP,
		configDir:    *config,
	}
	r, err := verifyOne(context.Background(), in)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	return report(stdout, r, *asJSON)
}

// recheckManifest re-verifies every pinned entry. Exit code is verified only if
// all entries pass; any refusal yields exitRefused, any operational error exitError.
func recheckManifest(path, config string, cliMinTier verify.Tier, cliMinTierSet bool, cliPolicy verify.CryptoPolicy, allowHTTP, asJSON bool, stdout, stderr io.Writer) int {
	m, err := manifest.Load(path)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	if len(m.Entries) == 0 {
		return errf(stderr, "no manifest entries to check (looked in %s)", path)
	}
	base := filepath.Dir(path)
	pErr := newPalette(stderr)
	pOut := newPalette(stdout)
	passed, refused, errored := 0, 0, 0
	for _, e := range m.Entries {
		file, ferr := resolveManifestFile(base, e.File)
		if ferr != nil {
			fmt.Fprintf(stderr, "%s %s: %v\n", pErr.boldRed("error:"), e.Name, ferr)
			errored++
			continue
		}
		entryMinTier := cliMinTier
		if e.Tier != "" {
			if parsed, perr := verify.ParseTier(e.Tier); perr == nil && parsed > entryMinTier {
				entryMinTier = parsed
			}
		}
		entryPolicy := cliPolicy
		if e.CryptoPolicy != "" {
			parsedPolicy, perr := verify.ParseCryptoPolicy(e.CryptoPolicy)
			if perr != nil {
				fmt.Fprintf(stderr, "%s %s: %v\n", pErr.boldRed("error:"), e.Name, perr)
				errored++
				continue
			}
			if parsedPolicy > entryPolicy {
				entryPolicy = parsedPolicy
			}
		}
		r, err := verifyOne(context.Background(), verifyInput{
			file: file, name: e.SumsName, sumsRef: e.SumsURL, sigRef: e.SigURL,
			keyReq: e.KeyFingerprint, hash: e.Hash, minTier: entryMinTier, minTierSet: cliMinTierSet,
			cryptoPolicy: entryPolicy, allowHTTP: allowHTTP, configDir: config,
		})
		if err != nil {
			fmt.Fprintf(stderr, "%s %s: %v\n", pErr.boldRed("error:"), e.Name, err)
			errored++
			continue
		}
		if code := report(stdout, r, asJSON); code == exitRefused {
			refused++
		} else {
			passed++
		}
	}
	if !asJSON {
		var parts []string
		if passed > 0 {
			parts = append(parts, pOut.boldGreen(fmt.Sprintf("✓ %d verified", passed)))
		}
		if refused > 0 {
			parts = append(parts, pOut.boldRed(fmt.Sprintf("✗ %d refused", refused)))
		}
		if errored > 0 {
			parts = append(parts, pOut.boldYellow(fmt.Sprintf("! %d errors", errored)))
		}
		fmt.Fprintf(stdout, "\n%s %s\n", strings.Join(parts, "  "), pOut.dim("("+path+")"))
	}
	if refused > 0 {
		return exitRefused
	}
	if errored > 0 {
		return exitError
	}
	return exitVerified
}

func resolveManifestFile(base, entryFile string) (string, error) {
	if filepath.IsAbs(entryFile) {
		return "", fmt.Errorf("unsafe absolute file path %q in manifest", entryFile)
	}
	clean := filepath.Clean(entryFile)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe path traversal %q in manifest", entryFile)
	}
	return filepath.Join(base, clean), nil
}
