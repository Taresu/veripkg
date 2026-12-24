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
		key          = fs.String("key", "", "require this signer primary-key full fingerprint (40/64 hex chars)")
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
// With asJSON it emits a single JSON document (manifestReport), so stdout stays
// parseable regardless of how many entries the manifest holds.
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
	rep := manifestReport{Manifest: path, Entries: make([]manifestEntryResult, 0, len(m.Entries))}
	for _, e := range m.Entries {
		file, ferr := resolveManifestFile(base, e.File)
		if ferr != nil {
			rep.recordError(e.Name, ferr, pErr, stderr)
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
				rep.recordError(e.Name, perr, pErr, stderr)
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
			rep.recordError(e.Name, err, pErr, stderr)
			continue
		}
		rep.Entries = append(rep.Entries, manifestEntryResult{Name: e.Name, Result: resultToJSON(r)})
		if r.Tier.OK() {
			rep.Summary.Verified++
		} else {
			rep.Summary.Refused++
		}
		if !asJSON {
			report(stdout, r, false)
		}
	}
	rep.Summary.Errors = len(rep.Errors)
	rep.Summary.OK = rep.Summary.Refused == 0 && rep.Summary.Errors == 0

	if asJSON {
		writeJSON(stdout, rep)
	} else {
		var parts []string
		if rep.Summary.Verified > 0 {
			parts = append(parts, pOut.boldGreen(fmt.Sprintf("✓ %d verified", rep.Summary.Verified)))
		}
		if rep.Summary.Refused > 0 {
			parts = append(parts, pOut.boldRed(fmt.Sprintf("✗ %d refused", rep.Summary.Refused)))
		}
		if rep.Summary.Errors > 0 {
			parts = append(parts, pOut.boldYellow(fmt.Sprintf("! %d errors", rep.Summary.Errors)))
		}
		fmt.Fprintf(stdout, "\n%s %s\n", strings.Join(parts, "  "), pOut.dim("("+path+")"))
	}
	if rep.Summary.Refused > 0 {
		return exitRefused
	}
	if rep.Summary.Errors > 0 {
		return exitError
	}
	return exitVerified
}

// recordError stores an entry-level operational error and mirrors it to stderr.
func (r *manifestReport) recordError(name string, err error, pErr palette, stderr io.Writer) {
	r.Errors = append(r.Errors, manifestEntryError{Name: name, Error: err.Error()})
	fmt.Fprintf(stderr, "%s %s: %v\n", pErr.boldRed("error:"), name, err)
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
