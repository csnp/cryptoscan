// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// A report quotes the code it lists, so a scan that reads one finds that code
// again. The commands in docs/ci.md that write a report into the folder they
// scan, or read a baseline there, leave that file out of the scan. Each of
// them, run as printed, passes a project whose one finding is reviewed,
// whatever the file held. Without --exclude it fails.
func TestCIPageCommandsLeaveTheirReportsOutOfTheScan(t *testing.T) {
	named := regexp.MustCompile(`--(output|baseline) (\S+)`)
	var commands []string
	for _, line := range strings.Split(readFile(t, "../../docs/ci.md"), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "- ")
		if strings.HasPrefix(line, "cryptoscan ") && named.MatchString(line) {
			commands = append(commands, line)
		}
	}
	// Three for the baseline, one with --ignore, two in the GitHub workflow
	// and one in the GitLab job.
	if len(commands) != 7 {
		t.Fatalf("docs/ci.md has %d commands that name a report, want 7: %q", len(commands), commands)
	}

	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			words := shellWord.FindAllString(command, -1)
			cmd := map[string]*cobra.Command{"scan": scanCmd, "gate": gateCmd, "cbom": cbomCmd}[words[1]]
			if cmd == nil || words[2] != "." {
				t.Fatal("this is not a scan of the folder it runs in")
			}
			args := words[3:]
			for i := range args {
				args[i] = strings.Trim(args[i], `"`)
			}
			files := map[string]string{}
			for _, m := range named.FindAllStringSubmatch(command, -1) {
				files[m[1]] = m[2]
			}

			chdirForTest(t, t.TempDir())
			writeFixtureFile(t, "app.py", "import hashlib\nh = hashlib.sha1(b\"a\")\n")
			if baseline := files["baseline"]; baseline != "" {
				runAny(t, scanCmd, ".", "--format", "json", "--pretty", "--output", baseline)
			}
			run := func(args []string) commandOutcome {
				t.Helper()
				if output := files["output"]; output != "" {
					writeFixtureFile(t, output, earlierText)
				}
				return runAny(t, cmd, ".", args...)
			}

			if got := run(args); got.code != 0 || got.stderr != "" {
				t.Errorf("exit code %d, want 0 and nothing on standard error:\n%s\n%s", got.code, got.stdout, got.stderr)
			}
			i := slices.Index(args, "--exclude")
			if i < 0 {
				t.Fatal("the command has no --exclude")
			}
			if got := run(slices.Delete(slices.Clone(args), i, i+2)); got.code != 1 {
				t.Errorf("without --exclude: exit code %d, want 1:\n%s\n%s", got.code, got.stdout, got.stderr)
			}
		})
	}
}
