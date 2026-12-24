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
	if err := parseInterspersed(fs, args); err != nil {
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
	pOut := newPalette(stdout)
	pErr := newPalette(stderr)
	for _, res := range results {
		if res.RevocationRecorded {
			fmt.Fprintf(stdout, "%s recorded revocation for key %s\n", pOut.boldYellow("!"), pOut.bold(res.Info.Fingerprint))
			continue
		}
		if len(res.Info.UserIDs) > 0 {
			fmt.Fprintf(stdout, "%s trusted key %s %s\n", pOut.boldGreen("✓"), pOut.bold(res.Info.Fingerprint), pOut.dim("("+strings.Join(res.Info.UserIDs, ", ")+")"))
		} else {
			fmt.Fprintf(stdout, "%s trusted key %s\n", pOut.boldGreen("✓"), pOut.bold(res.Info.Fingerprint))
		}
	}
	if strings.TrimSpace(*expectFpr) == "" {
		fmt.Fprintln(stderr, pErr.yellow("! confirm these fingerprints against an independent source before relying on them."))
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
	if err := parseInterspersed(fs, args); err != nil {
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
	pOut := newPalette(stdout)
	fmt.Fprintf(stdout, "%s untrusted key %s\n", pOut.boldGreen("✓"), pOut.bold(fpr))
	return exitVerified
}

// cmdKeys lists trusted key fingerprints and metadata.
func cmdKeys(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", keystoreDefault(), "config directory for trusted keys")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: veripkg keys [--config DIR]\n\n")
		fs.PrintDefaults()
	}
	if err := parseInterspersed(fs, args); err != nil {
		return exitError
	}
	if fs.NArg() > 0 {
		return errf(stderr, "keys takes no arguments (got %q)", fs.Args())
	}
	store, err := keystore.Open(*config)
	if err != nil {
		return errf(stderr, "%v", err)
	}
	infos, err := store.Inspect()
	if err != nil {
		return errf(stderr, "%v", err)
	}
	pOut := newPalette(stdout)
	if len(infos) == 0 {
		fmt.Fprintln(stdout, pOut.dim("no trusted keys"))
		return exitVerified
	}
	for _, info := range infos {
		glyph := pOut.green("●")
		var flags []string
		if info.Revoked {
			glyph = pOut.boldRed("✗")
			flags = append(flags, pOut.boldRed("[REVOKED]"))
		}
		if info.Expired {
			if !info.Revoked {
				glyph = pOut.boldYellow("!")
			}
			flags = append(flags, pOut.boldYellow("[EXPIRED]"))
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s", glyph, pOut.bold(info.Fingerprint))
		if info.Algorithm != "" {
			b.WriteByte(' ')
			b.WriteString(pOut.dim("[" + info.Algorithm + "]"))
		}
		if info.PostQuantum {
			b.WriteByte(' ')
			b.WriteString(pOut.boldGreen("[PQ]"))
		}
		if len(flags) > 0 {
			b.WriteByte(' ')
			b.WriteString(strings.Join(flags, " "))
		}
		if info.Expires != nil {
			b.WriteByte(' ')
			b.WriteString(pOut.dim("(expires " + info.Expires.Format("2006-01-02") + ")"))
		}
		if len(info.UserIDs) > 0 {
			b.WriteString("  ")
			b.WriteString(pOut.dim(strings.Join(info.UserIDs, ", ")))
		}
		fmt.Fprintln(stdout, b.String())
		for _, sk := range info.Subkeys {
			fmt.Fprintln(stdout, formatSubkey(pOut, sk))
		}
	}
	return exitVerified
}

// formatSubkey renders one subkey line, indented under its primary key.
func formatSubkey(pOut palette, sk pgp.SubkeyInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "    └ sub %s", sk.Fingerprint)
	if sk.Algorithm != "" {
		b.WriteString(" " + pOut.dim("["+sk.Algorithm+"]"))
	}
	if sk.PostQuantum {
		b.WriteString(" " + pOut.boldGreen("[PQ]"))
	}
	var caps []string
	if sk.CanSign {
		caps = append(caps, "sign")
	}
	if sk.CanEncrypt {
		caps = append(caps, "encrypt")
	}
	if len(caps) > 0 {
		b.WriteString(" " + pOut.dim("("+strings.Join(caps, ",")+")"))
	}
	if sk.Revoked {
		b.WriteString(" " + pOut.boldRed("[REVOKED]"))
	}
	if sk.Expired {
		b.WriteString(" " + pOut.boldYellow("[EXPIRED]"))
	}
	if sk.Expires != nil {
		b.WriteString(" " + pOut.dim("(expires "+sk.Expires.Format("2006-01-02")+")"))
	}
	return b.String()
}
