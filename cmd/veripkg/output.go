package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/Taresu/veripkg/internal/verify"
)

// manifestEntryResult pairs a manifest entry name with its verification result.
type manifestEntryResult struct {
	Name   string     `json:"name"`
	Result resultJSON `json:"result"`
}

// manifestEntryError records an entry that could not even be checked (bad path,
// unreadable manifest entry, invalid per-entry tier or policy).
type manifestEntryError struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

// manifestSummary aggregates a manifest re-check.
type manifestSummary struct {
	Verified int  `json:"verified"`
	Refused  int  `json:"refused"`
	Errors   int  `json:"errors"`
	OK       bool `json:"ok"`
}

// manifestReport is the single JSON document emitted by `veripkg verify --json`
// in manifest mode. Emitting one object (instead of one per entry) keeps stdout
// a valid JSON document no matter how many entries the manifest holds.
type manifestReport struct {
	Manifest string                `json:"manifest"`
	Entries  []manifestEntryResult `json:"entries"`
	Errors   []manifestEntryError  `json:"errors,omitempty"`
	Summary  manifestSummary       `json:"summary"`
}

// resultJSON is the stable machine-readable shape of a verification result.
type resultJSON struct {
	Tier               string `json:"tier"`
	OK                 bool   `json:"ok"`
	File               string `json:"file"`
	ActualHash         string `json:"actual_hash,omitempty"`
	ExpectedHash       string `json:"expected_hash,omitempty"`
	KeyFingerprint     string `json:"key_fingerprint,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	PrimaryAlgorithm   string `json:"primary_algorithm,omitempty"`
	HashAlgorithm      string `json:"hash_algorithm,omitempty"`
	PostQuantum        bool   `json:"post_quantum,omitempty"`
	CryptoAdvisory     string `json:"crypto_advisory,omitempty"`
	Warning            string `json:"warning,omitempty"`
	Reason             string `json:"reason"`
}

// resultToJSON converts a verification result to its stable JSON shape.
func resultToJSON(r verify.Result) resultJSON {
	return resultJSON{
		Tier:               r.Tier.String(),
		OK:                 r.Tier.OK(),
		File:               r.File,
		ActualHash:         r.ActualHash,
		ExpectedHash:       r.ExpectedHash,
		KeyFingerprint:     r.KeyFingerprint,
		SignatureAlgorithm: r.SignatureAlgorithm,
		PrimaryAlgorithm:   r.PrimaryAlgorithm,
		HashAlgorithm:      r.HashAlgorithm,
		PostQuantum:        r.PostQuantum,
		CryptoAdvisory:     r.CryptoAdvisory,
		Warning:            r.Warning,
		Reason:             r.Reason,
	}
}

// writeJSON encodes v as indented JSON followed by a newline.
func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// report prints a result and returns the process exit code implied by its tier.
func report(w io.Writer, r verify.Result, asJSON bool) int {
	if asJSON {
		writeJSON(w, resultToJSON(r))
	} else {
		p := newPalette(w)
		var badge string
		switch r.Tier {
		case verify.TierSigned:
			badge = p.boldGreen("✓ " + r.Tier.String())
		case verify.TierPinnedHash:
			badge = p.boldYellow("✓ " + r.Tier.String())
		default:
			badge = p.boldRed("✗ " + r.Tier.String())
		}
		fmt.Fprintf(w, "%s  %s\n", badge, p.bold(r.File))

		type row struct {
			label string
			value string
		}
		var rows []row
		if r.Reason != "" {
			rows = append(rows, row{"reason", r.Reason})
		}
		if r.ActualHash != "" {
			rows = append(rows, row{"sha256", r.ActualHash})
		}
		if r.KeyFingerprint != "" {
			val := r.KeyFingerprint
			if r.Tier == verify.TierSigned {
				val = p.cyan(val)
			}
			rows = append(rows, row{"key", val})
		}
		if r.SignatureAlgorithm != "" {
			algVal := formatSignatureAlgorithm(p, r)
			rows = append(rows, row{"alg", algVal})
		}
		if r.CryptoAdvisory != "" {
			rows = append(rows, row{"note", p.yellow(r.CryptoAdvisory)})
		}
		if r.Warning != "" {
			rows = append(rows, row{"warn", p.boldYellow(r.Warning)})
		}
		for i, rw := range rows {
			branch := "├─"
			if i == len(rows)-1 {
				branch = "└─"
			}
			fmt.Fprintf(w, "  %s %s  %s\n", p.dim(branch), p.dim(fmt.Sprintf("%-6s", rw.label)), rw.value)
		}
	}
	if r.Tier.OK() {
		return exitVerified
	}
	return exitRefused
}

func formatSignatureAlgorithm(p palette, r verify.Result) string {
	val := r.SignatureAlgorithm
	if r.HashAlgorithm != "" {
		val += " / " + r.HashAlgorithm
	}
	if r.PostQuantum {
		val += " " + p.boldGreen("[post-quantum]")
	}
	if r.PrimaryAlgorithm != "" && r.PrimaryAlgorithm != r.SignatureAlgorithm {
		val += " " + p.dim("(primary: "+r.PrimaryAlgorithm+")")
	}
	return val
}
