// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Every command that scans takes --exclude, with the same words in its help
// and in docs/commands.md. gate had no such flag, while its own report and
// docs/ci.md told its users to pass one, and the help of cbom and pqc left out
// the rules for the patterns.
func TestExcludeOnEveryCommandThatScans(t *testing.T) {
	data, err := os.ReadFile(commandsDoc)
	if err != nil {
		t.Fatal(err)
	}
	usage := scanCmd.Flags().Lookup("exclude").Usage
	for _, cmd := range []*cobra.Command{gateCmd, cbomCmd, pqcCmd} {
		flag := cmd.Flags().Lookup("exclude")
		if flag == nil {
			t.Errorf("%s has no --exclude flag", cmd.Name())
			continue
		}
		if flag.Usage != usage || flag.Shorthand != "e" || flag.DefValue != "" {
			t.Errorf("%s -%s, --exclude, default %q: usage %q, want -e, no default and scan's %q",
				cmd.Name(), flag.Shorthand, flag.DefValue, flag.Usage, usage)
		}
		_, block, _ := strings.Cut(string(data), "\ncryptoscan "+cmd.Name()+" [path or URL] [flags]\n")
		block, _, _ = strings.Cut(block, "\n```\n")
		row := regexp.MustCompile(`(?m)^  -e, --exclude string +` + regexp.QuoteMeta(usage) + `$`)
		if !row.MatchString(block) {
			t.Errorf("docs/commands.md: the flags of %s have no row for --exclude with the words of its help:\n%s", cmd.Name(), block)
		}
	}
}

// gate leaves out the files that scan leaves out for the same patterns, and
// what they held does not fail the run.
func TestGateExcludeFollowsTheRulesOfScan(t *testing.T) {
	dir := t.TempDir()
	all := []string{"app.py", "lib/deep/keys.py", "lib/keys.py", "web/[id].py", "web/index.py"}
	for _, name := range all {
		writeFixtureFile(t, filepath.Join(dir, name), "import hashlib\nh = hashlib.md5(b\"a\")\n")
	}
	for _, tt := range []struct {
		args []string
		left []string
	}{
		{nil, all},
		{[]string{"--exclude", "app.py"}, all[1:]},
		{[]string{"-e", "lib/*"}, []string{"app.py", "web/[id].py", "web/index.py"}},
		{[]string{"-e", "lib/deep/keys.py"}, []string{"app.py", "lib/keys.py", "web/[id].py", "web/index.py"}},
		{[]string{"--exclude", "web/[id].py"}, []string{"app.py", "lib/deep/keys.py", "lib/keys.py", "web/index.py"}},
		{[]string{"--exclude", "lib, app.py"}, []string{"web/[id].py", "web/index.py"}},
		{[]string{"--exclude", "*.py"}, nil},
	} {
		code := 1
		if len(tt.left) == 0 {
			code = 0
		}
		for cmd, args := range map[*cobra.Command][]string{
			gateCmd: {"--format", "json"},
			scanCmd: {"--format", "json", "--fail-on", "high"},
		} {
			got := runCommandWith(t, cmd, dir, append(args, tt.args...)...)
			var report jsonScan
			if err := json.Unmarshal([]byte(got.stdout), &report); err != nil {
				t.Fatalf("%s %v: the report is not JSON: %v\n%s%s", cmd.Name(), tt.args, err, got.stdout, got.err)
			}
			var files []string
			for _, f := range report.Findings {
				rel, err := filepath.Rel(dir, f.File)
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, filepath.ToSlash(rel))
			}
			slices.Sort(files)
			if files = slices.Compact(files); !slices.Equal(files, tt.left) || got.code != code {
				t.Errorf("%s %v: findings in %q and exit code %d, want %q and %d", cmd.Name(), tt.args, files, got.code, tt.left, code)
			}
		}
	}
}

// A list of patterns may have a space after each comma, in --include as in
// --exclude.
func TestIncludeTakesAListWithSpaces(t *testing.T) {
	dir := writeFixture(t, "app.py", "import hashlib\nh = hashlib.md5(b\"a\")\n")
	got := runCommandWith(t, scanCmd, dir, "--format", "json", "--include", "*.go, *.py")
	if !strings.Contains(got.stdout, `"MD5"`) {
		t.Errorf("scan --include \"*.go, *.py\" found nothing in app.py:\n%s%s", got.stdout, got.err)
	}
}
