// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// release150 holds what the 1.5.0 release accepts and writes, recorded from a
// build of its tag. A minor release may add to it and takes nothing away, so
// these files do not change before 2.0.0.
const release150 = "testdata/release-1.5.0"

// releaseTable returns the lines of a file in release150, split into fields.
func releaseTable(t *testing.T, name string) [][]string {
	t.Helper()
	var rows [][]string
	for _, line := range strings.Split(readFile(t, filepath.Join(release150, name)), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] != "#" {
			rows = append(rows, fields)
		}
	}
	if len(rows) == 0 {
		t.Fatalf("%s is empty, so this test would check nothing", name)
	}
	return rows
}

// releaseCommand returns the command called name.
func releaseCommand(t *testing.T, name string) *cobra.Command {
	t.Helper()
	for cmd := range scanCommands {
		if cmd.Name() == name {
			return cmd
		}
	}
	t.Fatalf("there is no command %s, which 1.5.0 has", name)
	return nil
}

// releaseProject writes the small project that the tables were recorded on.
// Its RSA and SHA-1 calls are HIGH, and nothing in it is CRITICAL, so the exit
// code follows the options.
func releaseProject(t *testing.T) string {
	t.Helper()
	dir := flagFixture(t)
	writeFixtureFile(t, filepath.Join(dir, "kem.go"), "package main\n\nimport \"crypto/mlkem\"\n\nfunc kem() { _, _ = mlkem.GenerateKey768() }\n")
	writeFixtureFile(t, filepath.Join(dir, "package.json"), `{"name": "demo", "dependencies": {"crypto-js": "^4.2.0"}}`+"\n")
	return dir
}

// Every flag of 1.5.0 is still there, with its short form, its type and its
// default.
func TestRelease150FlagsAreStillAccepted(t *testing.T) {
	for _, row := range releaseTable(t, "flags.txt") {
		command, name, short, kind, def := row[0], row[1], row[2], row[3], row[4]
		cmd := releaseCommand(t, command)
		f := cmd.Flags().Lookup(name)
		if f == nil {
			t.Errorf("%s --%s is gone", command, name)
			continue
		}
		got := []string{f.Shorthand, f.Value.Type(), strconv.Quote(f.DefValue)}
		want := []string{strings.Trim(short, "-"), kind, def}
		if !slices.Equal(got, want) {
			t.Errorf("%s --%s has short form, type and default %q, in 1.5.0 %q", command, name, got, want)
		}
	}
}

// Each command line that 1.5.0 accepts ends with the same exit code.
func TestRelease150CommandsKeepTheirExitCode(t *testing.T) {
	dir, out := releaseProject(t), t.TempDir()
	writeFixtureFile(t, filepath.Join(out, "cryptoscan.yaml"), "ignore:\n  patterns:\n    - MD5-001\n")
	runAny(t, scanCmd, dir, "--stream=false", "--format", "json", "--output", filepath.Join(out, "baseline.json"))

	tried := map[string]bool{}
	for _, row := range releaseTable(t, "exit-codes.txt") {
		want, command, args := row[0], row[1], row[2:]
		cmd := releaseCommand(t, command)
		for i, arg := range args {
			if name, isLong := strings.CutPrefix(arg, "--"); isLong {
				name, _, _ = strings.Cut(name, "=")
				tried[command+" "+name] = true
			}
			args[i] = strings.ReplaceAll(arg, "{out}", out)
		}
		t.Run(strings.Join(row[1:], " "), func(t *testing.T) {
			if got := runAny(t, cmd, dir, args...); strconv.Itoa(got.code) != want {
				t.Errorf("exit code %d, in 1.5.0 %s\n%s", got.code, want, got.stderr)
			}
		})
	}
	for _, row := range releaseTable(t, "flags.txt") {
		if !tried[row[0]+" "+row[1]] {
			t.Errorf("exit-codes.txt has no command line with %s --%s", row[0], row[1])
		}
	}
}

// jsonKinds adds to kinds the kinds of value found at each key path of v.
// The keys of an object that counts by name are written as *.
func jsonKinds(v any, path string, kinds map[string][]string) {
	add := func(kind string) {
		if !slices.Contains(kinds[path], kind) {
			kinds[path] = append(kinds[path], kind)
		}
	}
	switch v := v.(type) {
	case map[string]any:
		add("object")
		last := path[strings.LastIndex(path, ".")+1:]
		byName := last == "languageStats" || strings.HasPrefix(last, "by")
		for key, value := range v {
			if byName {
				key = "*"
			}
			jsonKinds(value, path+"."+key, kinds)
		}
	case []any:
		add("array")
		for _, value := range v {
			jsonKinds(value, path+"[]", kinds)
		}
	case string:
		add("string")
	case float64:
		add("number")
	case bool:
		add("bool")
	case nil:
		add("null")
	}
}

// Every key that 1.5.0 writes is still written, with the same kind of value.
func TestRelease150JSONKeysKeepTheirType(t *testing.T) {
	// The differences that a release has made since, each with its reason.
	gone := map[string]string{
		"json.txt .findings[].securityLevel.quantumSecurityBits": "an estimate that no cited standard gives",
		"cbom.txt .metadata.component.description":               "the component is the scanned project now, and the score it described is in metadata.properties",
	}

	dir, out := releaseProject(t), t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "weak.py"), "key_type = \"RSA-1024\"\nc = DES.new(key)\n")
	writeFixtureFile(t, filepath.Join(dir, "broken", "package.json"), "{")
	// The first line of a key file, in two parts: there is no key here.
	writeFixtureFile(t, filepath.Join(dir, "made_up.py"), "first_line = \"-----BEGIN RSA "+"PRIVATE KEY-----\"\n")
	configFile := filepath.Join(out, "cryptoscan.yaml")
	writeFixtureFile(t, configFile, "ignore:\n  patterns:\n    - MD5-001\n")

	for _, tt := range []struct {
		table string
		cmd   *cobra.Command
		args  []string
	}{
		{"json.txt", scanCmd, []string{"--format", "json", "--verbose", "--config", configFile}},
		{"json.txt", gateCmd, []string{"--format", "json", "--config", configFile}},
		{"pqc.txt", pqcCmd, []string{"--format", "json"}},
		{"sarif.txt", scanCmd, []string{"--format", "sarif", "--verbose", "--config", configFile}},
		{"cbom.txt", scanCmd, []string{"--format", "cbom", "--verbose"}},
		{"cbom.txt", cbomCmd, nil},
	} {
		t.Run(fmt.Sprint(tt.cmd.Name(), " ", tt.table), func(t *testing.T) {
			var report any
			if err := json.Unmarshal([]byte(runAny(t, tt.cmd, dir, tt.args...).stdout), &report); err != nil {
				t.Fatalf("the output is not JSON: %v", err)
			}
			got := map[string][]string{}
			jsonKinds(report, "", got)
			for _, row := range releaseTable(t, tt.table) {
				path, want := row[0], row[1]
				if len(got[path]) == 0 {
					if gone[tt.table+" "+path] == "" {
						t.Errorf("%s is gone, in 1.5.0 it is a %s", path, want)
					}
					continue
				}
				for _, kind := range got[path] {
					if kind != want {
						t.Errorf("%s is a %s, in 1.5.0 it is a %s", path, kind, want)
					}
				}
			}
		})
	}
}

// A flag that has no effect any more is out of the help, so that nobody new
// takes it up.
func TestFlagsWithoutEffectAreNotInTheHelp(t *testing.T) {
	scanCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Deprecated != "" && strings.Contains(scanCmd.LocalFlags().FlagUsages(), "--"+f.Name) {
			t.Errorf("scan --help lists --%s, which is deprecated", f.Name)
		}
	})
}

// The CSV report has the columns of 1.5.0, in the same order.
func TestRelease150CSVColumnsAreStillThere(t *testing.T) {
	want := strings.TrimSpace(readFile(t, filepath.Join(release150, "csv-header.txt")))
	got, _, _ := strings.Cut(runAny(t, scanCmd, releaseProject(t), "--format", "csv").stdout, "\n")
	if got = strings.TrimSpace(got); got != want {
		t.Errorf("the CSV header is\n\t%s\nin 1.5.0\n\t%s", got, want)
	}
}

// A report on a terminal has colours, unless NO_COLOR is set.
func TestNoColorVariableIsHonoured(t *testing.T) {
	fakeTerminal(t)
	dir := releaseProject(t)
	for _, tt := range []struct {
		value   string
		colours bool
	}{{"", true}, {"1", false}} {
		t.Setenv("NO_COLOR", tt.value)
		if got := strings.Contains(runAny(t, scanCmd, dir).stdout, "\x1b["); got != tt.colours {
			t.Errorf("with NO_COLOR=%q the report has colours: %t, want %t", tt.value, got, tt.colours)
		}
	}
}

// The change log lists, in one place, what a user of 1.5.0 may notice, with a
// next step in each entry.
func TestChangelogListsWhatToDoWhenUpgrading(t *testing.T) {
	_, list, found := strings.Cut(readFile(t, "../../CHANGELOG.md"), "\n### Upgrading from 1.5\n")
	if !found {
		t.Fatal("CHANGELOG.md has no section Upgrading from 1.5")
	}
	list, _, _ = strings.Cut(list, "\n### ")
	list = strings.Join(strings.Fields(list), " ")
	for _, topic := range []string{
		"`.cryptoscan.yaml`", "`license_check.py`", "`createCipher`", "`ruleId`", "`guidance`", "`--exclude ./name`",
		"`gate README.md`", "`metadata.component`", "`--max-depth`", "`--context`", "cannot be read", "`UNSCORED`",
		"`baseline:`", "save the baseline again", "`RSA-1024`", "`protocol`", "`Hardcoded Key Size`",
		"`scan --fail-on`", "`ignore.files`", "standard error", "`metadata.scanRoot`",
		"`src/**/*.pb.go`", "`--include src`", "`sign_docs.py`", "`skippedKinds`", "`Dependencies`",
		"`quantumSecurityBits`", "Falcon, Kyber and LMS", "`nistQuantumSecurityLevel`",
	} {
		if !strings.Contains(list, topic) {
			t.Errorf("Upgrading from 1.5 does not name %s", topic)
		}
	}
}

// The README says what a minor release may change.
func TestReadmeSaysWhatAMinorReleaseMayDo(t *testing.T) {
	text := strings.Join(strings.Fields(readFile(t, "../../README.md")), " ")
	for _, want := range []string{
		"A minor release can find more, so a gate that passed can fail.",
		"It removes no flag and does not change the type of a JSON field. It drops a field only when its value was wrong or had no source, and \"Upgrading\" then names the field.",
		"CryptoScan is a command. Its Go packages under `pkg/` are not a supported library and can change in any release.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("README.md does not say %q", want)
		}
	}
}
