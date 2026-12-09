package main

import (
	"flag"
	"io"
	"strings"
	"testing"
)

func TestParseInterspersed(t *testing.T) {
	newFS := func() (*flag.FlagSet, *string, *bool) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		s := fs.String("sums", "", "")
		b := fs.Bool("json", false, "")
		return fs, s, b
	}

	t.Run("flags before positional", func(t *testing.T) {
		fs, s, b := newFS()
		if err := parseInterspersed(fs, []string{"--json", "--sums", "SUMS", "app.deb"}); err != nil {
			t.Fatal(err)
		}
		if !*b || *s != "SUMS" || fs.NArg() != 1 || fs.Arg(0) != "app.deb" {
			t.Fatalf("got json=%v sums=%q args=%v", *b, *s, fs.Args())
		}
	})

	t.Run("flags after positional", func(t *testing.T) {
		fs, s, b := newFS()
		if err := parseInterspersed(fs, []string{"app.deb", "--sums", "SUMS", "--json"}); err != nil {
			t.Fatal(err)
		}
		if !*b || *s != "SUMS" || fs.NArg() != 1 || fs.Arg(0) != "app.deb" {
			t.Fatalf("got json=%v sums=%q args=%v", *b, *s, fs.Args())
		}
	})

	t.Run("mixed with equals and terminator", func(t *testing.T) {
		fs, s, b := newFS()
		if err := parseInterspersed(fs, []string{"my-app", "--sums=SUMS", "--json", "--", "-literal-file"}); err != nil {
			t.Fatal(err)
		}
		if !*b || *s != "SUMS" || fs.NArg() != 2 || fs.Arg(0) != "my-app" || fs.Arg(1) != "-literal-file" {
			t.Fatalf("got json=%v sums=%q args=%v", *b, *s, fs.Args())
		}
	})

	t.Run("unknown flag still fails", func(t *testing.T) {
		fs, _, _ := newFS()
		err := parseInterspersed(fs, []string{"app.deb", "--bogus"})
		if err == nil || !strings.Contains(err.Error(), "bogus") {
			t.Fatalf("expected unknown flag error, got %v", err)
		}
	})
}
