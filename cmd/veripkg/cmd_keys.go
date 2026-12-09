package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Taresu/veripkg/internal/fetcher"
	"github.com/Taresu/veripkg/internal/keystore"
	"github.com/Taresu/veripkg/internal/pgp"
)

func keystoreDefault() string { return keystore.DefaultDir() }

// cmdTrustKey records a GPG public key as trusted. This is the explicit act of
// trust that makes a later VERIFIED (signed) result meaningful. Remote URLs
// require --expect-fingerprint so a network fetch cannot silently inject a key.
func cmdTrustKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		config     = fs.String("config", keystoreDefault(), "config directory for trusted keys")
		expectFpr  = fs.String("expect-fingerprint", "", "require key to match this full fingerprint before trusting")
		allowMulti = fs.Bool("allow-multi", false, "allow importing multiple keys from a single key bundle")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: veripkg trust-key [--expect-fingerprint FINGERPRINT] <keyfile-or-https-url>\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() != 1 {
		return errf(stderr, "trust-key requires one key file or URL")
	}

	ref := fs.Arg(0)
	if _, isLocal := fetcher.LocalPath(ref); !isLocal && strings.TrimSpace(*expectFpr) == "" {
		return errf(stderr, "refusing to trust a key from a remote URL without --expect-fingerprint <40-hex-fpr>")
	}

	data, err := fetcher.Fetch(context.Background(), ref)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	store, err := keystore.Open(*config)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	results, err := store.TrustWithOptions(data, keystore.TrustOptions{
		ExpectFingerprint: *expectFpr,
		AllowMulti:        *allowMulti,
	})
	if err != nil {
		return errf(stderr, "%v", err)
	}
	for _, res := range results {
		if res.RevocationRecorded {
			fmt.Fprintf(stdout, "recorded revocation for key %s\n", res.Info.Fingerprint)
			continue
		}
		if len(res.Info.UserIDs) > 0 {
			fmt.Fprintf(stdout, "trusted key %s (%s)\n", res.Info.Fingerprint, strings.Join(res.Info.UserIDs, ", "))
		} else {
			fmt.Fprintf(stdout, "trusted key %s\n", res.Info.Fingerprint)
		}
	}
	if strings.TrimSpace(*expectFpr) == "" {
		fmt.Fprintln(stderr, "confirm these fingerprints against an independent source before relying on them.")
	}
	return exitVerified
}

// cmdUntrustKey removes a trusted key by its full fingerprint.
func cmdUntrustKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("untrust-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", keystoreDefault(), "config directory for trusted keys")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: veripkg untrust-key <fingerprint>\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() != 1 {
		return errf(stderr, "untrust-key requires one full fingerprint")
	}
	fpr, err := pgp.ValidateFingerprint(fs.Arg(0))
	if err != nil {
		return errf(stderr, "%v", err)
	}
	store, err := keystore.Open(*config)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	if err := store.Remove(fpr); err != nil {
		return errf(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "untrusted key %s\n", fpr)
	return exitVerified
}

// cmdKeys lists trusted key fingerprints and metadata.
func cmdKeys(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", keystoreDefault(), "config directory for trusted keys")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	store, err := keystore.Open(*config)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	infos, err := store.Inspect()
	if err != nil {
		return errf(stderr, "%v", err)
	}
	if len(infos) == 0 {
		fmt.Fprintln(stdout, "no trusted keys")
		return exitVerified
	}
	for _, info := range infos {
		var flags []string
		if info.Revoked {
			flags = append(flags, "REVOKED")
		}
		if info.Expired {
			flags = append(flags, "EXPIRED")
		}
		line := info.Fingerprint
		if len(flags) > 0 {
			line += " [" + strings.Join(flags, ",") + "]"
		}
		if info.Expires != nil {
			line += " (expires " + info.Expires.Format("2006-01-02") + ")"
		}
		if len(info.UserIDs) > 0 {
			line += "  " + strings.Join(info.UserIDs, ", ")
		}
		fmt.Fprintln(stdout, line)
	}
	return exitVerified
}
