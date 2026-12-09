package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// palette emits ANSI SGR escapes only when the destination supports color
// (an interactive character device, or explicitly forced), honoring NO_COLOR.
type palette struct {
	color bool
}

func newPalette(w io.Writer) palette {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return palette{color: false}
	}
	if v := os.Getenv("CLICOLOR_FORCE"); v != "" && v != "0" {
		return palette{color: true}
	}
	if v := os.Getenv("FORCE_COLOR"); v != "" && v != "0" {
		return palette{color: true}
	}
	if f, ok := w.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			return palette{color: true}
		}
	}
	return palette{color: false}
}

func (p palette) wrap(code, s string) string {
	if !p.color || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) bold(s string) string       { return p.wrap("1", s) }
func (p palette) dim(s string) string        { return p.wrap("2", s) }
func (p palette) green(s string) string      { return p.wrap("32", s) }
func (p palette) boldGreen(s string) string  { return p.wrap("1;32", s) }
func (p palette) yellow(s string) string     { return p.wrap("33", s) }
func (p palette) boldYellow(s string) string { return p.wrap("1;33", s) }
func (p palette) boldRed(s string) string    { return p.wrap("1;31", s) }
func (p palette) cyan(s string) string       { return p.wrap("36", s) }
func (p palette) boldCyan(s string) string   { return p.wrap("1;36", s) }

var bannerLines = [][2]string{
	{" ╭─────╮ ", " ██╗   ██╗███████╗██████╗ ██╗██████╗ ██╗  ██╗ ██████╗"},
	{" │ ╔═╗ │ ", " ██║   ██║██╔════╝██╔══██╗██║██╔══██╗██║ ██╔╝██╔════╝"},
	{" │ ╚✓╝ │ ", " ██║   ██║█████╗  ██████╔╝██║██████╔╝█████╔╝ ██║  ███╗"},
	{" ╰──┬──╯ ", " ╚██╗ ██╔╝██╔══╝  ██╔══██╗██║██╔═══╝ ██╔═██╗ ██║   ██║"},
	{"    ┴    ", "  ╚████╔╝ ███████╗██║  ██║██║██║     ██║  ██╗╚██████╔╝"},
	{"         ", "   ╚═══╝  ╚══════╝╚═╝  ╚═╝╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝"},
}

func renderBanner(w io.Writer) string {
	p := newPalette(w)
	var b strings.Builder
	b.WriteByte('\n')
	for _, pair := range bannerLines {
		b.WriteString(p.boldGreen(pair[0]))
		b.WriteString(p.boldCyan(pair[1]))
		b.WriteByte('\n')
	}
	return b.String()
}

func renderUsage(w io.Writer) string {
	p := newPalette(w)
	var b strings.Builder

	b.WriteString(p.bold("veripkg"))
	b.WriteString(" — verify out-of-band downloads against a trusted source\n\n")

	b.WriteString(p.bold("USAGE:\n"))
	b.WriteString("    veripkg <command> [options]\n\n")

	b.WriteString(p.bold("COMMANDS:\n"))
	cmds := [][2]string{
		{"verify", "Verify a file (or, with no file, re-check the manifest)"},
		{"pin", "Verify a file and record it in the manifest for re-checking"},
		{"trust-key", "Record a GPG public key as trusted (for signed verification)"},
		{"untrust-key", "Remove a trusted GPG public key by fingerprint"},
		{"keys", "List trusted key fingerprints and status"},
		{"version", "Print version"},
	}
	for _, c := range cmds {
		fmt.Fprintf(&b, "    %s  %s\n", p.boldCyan(fmt.Sprintf("%-13s", c[0])), c[1])
	}
	b.WriteString("\nRun \"veripkg <command> -h\" for command-specific options.\n\n")

	b.WriteString(p.bold("TRUST TIERS (printed on every verification):\n"))
	fmt.Fprintf(&b, "    %s        file matched a SHA256SUMS signed by a trusted key\n",
		p.boldGreen("✓ VERIFIED (signed)"))
	fmt.Fprintf(&b, "    %s   file matched a hash you recorded earlier\n",
		p.boldYellow("✓ VERIFIED (pinned hash)"))
	fmt.Fprintf(&b, "    %s               no independent trusted source — treated as failure\n\n",
		p.boldRed("✗ UNVERIFIED"))

	b.WriteString(p.bold("EXIT CODES & OUTPUT:\n"))
	fmt.Fprintf(&b, "    %s verified   %s unverified/refused   %s operational error\n",
		p.boldGreen("0"), p.boldRed("2"), p.boldYellow("1"))
	b.WriteString(p.dim("    Tip: pass --json for machine-readable output; set NO_COLOR=1 to disable colors.\n"))

	return b.String()
}
