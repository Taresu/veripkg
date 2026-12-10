package main

import (
	"flag"
	"strings"
)

// parseInterspersed parses args with fs while allowing flags to appear before
// or after positional arguments (matching common CLI conventions such as
// `veripkg verify <file> --sums ... --sig ...`). Arguments after `--` are
// always treated as positional.
func parseInterspersed(fs *flag.FlagSet, args []string) error {
	flags := make([]string, 0, len(args))
	var positionals []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			if strings.HasPrefix(arg, "---") {
				flags = append(flags, arg)
				continue
			}
			trimmed := strings.TrimPrefix(arg, "--")
			if trimmed == arg {
				trimmed = strings.TrimPrefix(arg, "-")
			}
			name, _, hasEq := strings.Cut(trimmed, "=")
			f := fs.Lookup(name)
			if f == nil {
				flags = append(flags, arg)
				continue
			}
			bf, isBool := f.Value.(interface{ IsBoolFlag() bool })
			boolFlag := isBool && bf.IsBoolFlag()
			flags = append(flags, arg)
			if !hasEq && !boolFlag && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}

	reordered := flags
	if len(positionals) > 0 {
		reordered = append(reordered, "--")
		reordered = append(reordered, positionals...)
	}
	return fs.Parse(reordered)
}

// flagWasSet reports whether the named flag was given on the command line,
// as opposed to holding its default value.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}
