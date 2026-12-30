// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// citedFlag matches a flag written out in a text, such as --fail-on.
var citedFlag = regexp.MustCompile(`(?:^|[^-A-Za-z0-9])--([a-z]+(?:[-_][a-z]+)*)`)

// flagLast matches a text that ends with a flag, whose value comes next.
var flagLast = regexp.MustCompile(`(?:^| )-[-a-z]+ $`)

// sentenceEnd matches the end of a sentence with more text after it.
var sentenceEnd = regexp.MustCompile(`\w[.;] `)

// citation is a flag that a text names.
type citation struct {
	flag string
	cmd  *cobra.Command // the command the line names before the flag, or nil
	line string
}

// allCommands returns every command of ours, the root command first. Cobra adds
// help and completion when a command runs, so they are there after some tests
// and not after others.
func allCommands() []*cobra.Command {
	all := []*cobra.Command{rootCmd}
	for i := 0; i < len(all); i++ {
		for _, cmd := range all[i].Commands() {
			if cmd.Name() != "help" && cmd.Name() != "completion" {
				all = append(all, cmd)
			}
		}
	}
	return all
}

// citations returns the flags that text names.
func citations(text string) []citation {
	var found []citation
	for _, line := range strings.Split(text, "\n") {
		for _, at := range citedFlag.FindAllStringSubmatchIndex(line, -1) {
			found = append(found, citation{line[at[2]:at[3]], commandNamed(line[:at[2]-2]), strings.TrimSpace(line)})
		}
	}
	return found
}

// commandNamed returns the command that before names, where before is what a
// line holds up to a flag: "cryptoscan scan . " and "equivalent to scan " name
// scan. It is nil when before names none, or names one in an earlier sentence.
func commandNamed(before string) *cobra.Command {
	var named *cobra.Command
	last, length := -1, 0
	for _, cmd := range allCommands() {
		words := strings.TrimPrefix(cmd.CommandPath(), rootCmd.Name()+" ") + " "
		at := strings.LastIndex(before, rootCmd.Name()+" "+words)
		if at >= 0 && sentenceEnd.MatchString(before[at:]) {
			at = -1
		}
		rest, ends := strings.CutSuffix(before, words)
		if ends && (rest == "" || strings.ContainsAny(rest[len(rest)-1:], " (`\"")) && !flagLast.MatchString(rest) {
			at = len(rest)
		}
		if at > last || at == last && at >= 0 && len(words) > length {
			named, last, length = cmd, at, len(words)
		}
	}
	return named
}

// check reports the flag when the command named before it does not have it or,
// where none is named, when none of owners has it.
func (c citation) check(t *testing.T, where string, owners ...*cobra.Command) {
	t.Helper()
	if c.cmd != nil {
		owners = []*cobra.Command{c.cmd}
	}
	var names []string
	for _, cmd := range owners {
		// Cobra adds --help and --version when a command runs.
		if c.flag == "help" || c.flag == "version" || cmd.Flag(c.flag) != nil {
			return
		}
		names = append(names, cmd.Name())
	}
	t.Errorf("%s names --%s, a flag that does not exist on %s: %s", where, c.flag, strings.Join(names, ", "), c.line)
}

// A flag that a help text names exists on the command it names or, in the help
// of scan and gate, on that command. The help of the other commands also names
// flags of scan in passing.
func TestHelpNamesFlagsThatExist(t *testing.T) {
	for _, cmd := range allCommands() {
		owners := allCommands()
		if cmd == scanCmd || cmd == gateCmd {
			owners = []*cobra.Command{cmd}
		}
		help := strings.Join([]string{cmd.Short, cmd.Long, cmd.Example, cmd.LocalFlags().FlagUsages()}, "\n")
		for _, c := range citations(help) {
			c.check(t, cmd.CommandPath()+" --help", owners...)
		}
	}
}

// notOurs holds the flags in the documents that no command of ours has, with
// what has them.
var notOurs = map[string]string{
	"ci":              "another scanner, in the release walk",
	"clean":           "the release tool, in the release walk",
	"no-descriptions": "completion, which cobra adds",
	"ref":             "the GitHub CLI",
	"repo":            "the GitHub CLI",
	"signer-workflow": "the GitHub CLI",
	"snapshot":        "the release tool, in the release walk",
	"source-digest":   "the GitHub CLI",
	"source-ref":      "the GitHub CLI",
}

// Every flag in the README and the documents exists on the command that its
// line names or, where the line names none, on one of ours.
func TestDocumentsNameFlagsThatExist(t *testing.T) {
	documents := []string{"../../README.md"}
	err := filepath.WalkDir("../../docs", func(path string, _ fs.DirEntry, err error) error {
		if filepath.Ext(path) == ".md" {
			documents = append(documents, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range documents {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range citations(string(data)) {
			if notOurs[c.flag] == "" {
				checked++
				c.check(t, path, allCommands()...)
			}
		}
	}
	if checked == 0 {
		t.Error("no document names a flag, so this test checked nothing")
	}
}

// notFromGate holds the texts that name a flag gate does not have and that
// gate does not print, with the reason it does not.
var notFromGate = map[string]string{
	"Check that the folder for --output exists and that you can write to it.":  "printed when --output was given",
	"--max-depth must be 0 (unlimited) or a positive number, not %d":           "printed for a value of --max-depth",
	"--context must be 0 or a positive number, not %d":                         "printed for a value of --context",
	"cryptoscan: --group-by %s has no effect. The value that has one is %s.\n": "printed for a value of --group-by",
	" is below --min-severity":                                                 "gate has no --min-severity to leave a finding out with",
	"unknown --category %q (valid: %s)":                                        "printed by patterns",
	"unknown --quantum %q (valid: %s)":                                         "printed by patterns",
}

// gate prints the reports, notices and errors of a scan, and a next step with
// a flag that gate does not have is one its users cannot take: the report told
// them to pass --exclude, which only the other commands had. Every text in the
// source, apart from the help, names flags that gate has, or says which
// command has them.
func TestTextsNameFlagsThatGateHas(t *testing.T) {
	isHelp := func(text string) bool {
		found := false
		for _, cmd := range allCommands() {
			found = found || slices.Contains([]string{cmd.Short, cmd.Long, cmd.Example}, text)
			cmd.LocalFlags().VisitAll(func(f *pflag.Flag) { found = found || strings.Contains(f.Usage, text) })
		}
		return found
	}

	checked, unused := 0, maps.Clone(notFromGate)
	for _, folder := range []string{"cmd", "internal", "pkg"} {
		paths, err := filepath.Glob(filepath.Join("../..", folder, "*/*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("no Go files in %s: %v", folder, err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				literal, ok := n.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatal(err)
				}
				// A flag alone is an argument, or part of a command line.
				if word := strings.TrimSpace(text); word == citedFlag.FindString(word) || isHelp(text) {
					return true
				}
				if _, ok := notFromGate[text]; ok {
					delete(unused, text)
					return true
				}
				for _, c := range citations(text) {
					checked++
					c.check(t, path, gateCmd)
				}
				return true
			})
		}
	}
	if checked == 0 {
		t.Error("no text names a flag, so this test checked nothing")
	}
	for text, reason := range unused {
		t.Errorf("notFromGate lists %q (%s), which the source no longer has", text, reason)
	}
}

func TestCommandNamed(t *testing.T) {
	for before, want := range map[string]*cobra.Command{
		"  Show them with: cryptoscan scan %s ":                  scanCmd,
		"cryptoscan scan . --format json ":                       scanCmd,
		"cryptoscan scan . --format cbom ":                       scanCmd,
		"Write a CBOM (equivalent to scan ":                      scanCmd,
		"  12 withheld (scan ":                                   scanCmd,
		"  cryptoscan patterns list ":                            patternsListCmd,
		"Leave it out with `gate ":                               gateCmd,
		"as in \"scan ":                                          scanCmd,
		"cryptoscan scan . | cryptoscan gate /dev/stdin ":        gateCmd,
		"Print the version with cryptoscan ":                     rootCmd,
		"Fix the file, or add ":                                  nil,
		"stops the scan. Fix the file, or add ":                  nil,
		"run cryptoscan scan on the folder. In a pipeline pass ": nil,
	} {
		if got := commandNamed(before); got != want {
			t.Errorf("commandNamed(%q) = %v, want %v", before, got, want)
		}
	}
}
