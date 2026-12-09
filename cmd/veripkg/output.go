package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/Taresu/veripkg/internal/verify"
)

// resultJSON is the stable machine-readable shape of a verification result.
type resultJSON struct {
	Tier           string `json:"tier"`
	OK             bool   `json:"ok"`
	File           string `json:"file"`
	ActualHash     string `json:"actual_hash,omitempty"`
	ExpectedHash   string `json:"expected_hash,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	Reason         string `json:"reason"`
}

// report prints a result and returns the process exit code implied by its tier.
func report(w io.Writer, r verify.Result, asJSON bool) int {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resultJSON{
			Tier:           r.Tier.String(),
			OK:             r.Tier.OK(),
			File:           r.File,
			ActualHash:     r.ActualHash,
			ExpectedHash:   r.ExpectedHash,
			KeyFingerprint: r.KeyFingerprint,
			Reason:         r.Reason,
		})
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
