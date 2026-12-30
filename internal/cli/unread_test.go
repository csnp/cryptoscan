// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
	"github.com/spf13/cobra"
)

// unreadStep is the next step for what could not be read.
const unreadStep = "Fix the cause shown and scan again, or leave them out: pass each path, as seen from the scanned directory (for a single file, its name), to --exclude.\n"

// lockPath takes every permission from the file or directory at path until
// the test ends. It skips the test for a user who can read it all the same,
// such as root.
func lockPath(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, info.Mode().Perm()) })
	if f, err := os.Open(path); err == nil {
		f.Close()
		t.Skip("this user can read what has no permissions")
	}
}

// reportAndCode runs gate or scan on target and returns the text report it
// prints and its exit code.
func reportAndCode(t *testing.T, command, target string) (string, int) {
	t.Helper()
	var code int
	var err error
	out := captureStdout(func() {
		if command == "gate" {
			code, err = gateTarget(gateCmd, target)
		} else {
			code, err = scanTarget(scanCmd, target)
		}
	})
	if err != nil {
		t.Fatalf("%s failed: %v", command, err)
	}
	return out, code
}

// The help says that gate fails when a file could not be analyzed. A file
// that could not be read passed, and so did a directory that could not be
// listed: gate exited 0 and did not name them. The next step leaves one out.
func TestGateFailsForWhatItCouldNotRead(t *testing.T) {
	const source = "import hashlib\nh = hashlib.md5(b\"a\")\n"
	for entry, reason := range map[string]string{
		"app.py":      "could not be read: permission denied",
		"src/keys.py": "could not be read: permission denied",
		"private":     "directory could not be read: permission denied",
	} {
		t.Run(entry, func(t *testing.T) {
			resetPipelineFlags(t)
			dir := t.TempDir()
			writeFixtureFile(t, filepath.Join(dir, "plain.py"), "x = 1\n")
			path := filepath.Join(dir, entry)
			if filepath.Ext(entry) == "" {
				writeFixtureFile(t, filepath.Join(path, "app.py"), source)
			} else {
				writeFixtureFile(t, path, source)
			}
			lockPath(t, path)

			lines := path + "  " + reason + "\n  " + unreadStep
			for _, target := range []string{dir, path} {
				for command, want := range map[string]int{"gate": 1, "scan": 0} {
					if out, code := reportAndCode(t, command, target); code != want || !strings.Contains(out, lines) {
						t.Errorf("%s %s: exit code %d, want %d and %q:\n%s", command, target, code, want, lines, out)
					}
				}
			}

			rules := filepath.Join(t.TempDir(), "rules.yaml")
			writeFixtureFile(t, rules, "ignore:\n  files:\n    - "+entry+"\n")
			for _, args := range [][]string{{"--exclude", entry}, {"--config", rules}} {
				got := runCommandWith(t, gateCmd, dir, args...)
				if got.code != 0 || strings.Contains(got.stdout, "could not be read") {
					t.Errorf("gate %v, which leave out %s: exit code %d, want 0 and no reason:\n%s", args, entry, got.code, got.stdout)
				}
			}
		})
	}
}

// The text report on the screen lists the files itself. With any other format,
// and with a report that went to a file, the list goes to standard error, with
// the same limit and next steps, also for a file the list does not name.
func TestNoticeOnFilesNotAnalyzed(t *testing.T) {
	var files []scanner.UnanalyzedFile
	var named strings.Builder
	for i := 1; i <= 12; i++ {
		u := scanner.UnanalyzedFile{File: fmt.Sprintf("src/%02d.js", i), Reason: "could not be read: permission denied"}
		switch i {
		case 1:
			u = scanner.UnanalyzedFile{File: "src/01", Reason: "directory could not be read: permission denied"}
		case 12:
			u = scanner.UnanalyzedFile{File: "src/12.js", Line: 4, Reason: "internal error: slice bounds out of range"}
		}
		if i <= 10 {
			fmt.Fprintf(&named, "  %s  %s\n", u.File, u.Reason)
		}
		files = append(files, u)
	}
	want := "cryptoscan: 11 files and 1 directory could not be analyzed, so this report may be incomplete:\n" +
		named.String() +
		"  and 2 more, listed under unanalyzedFiles in --format json\n" +
		"cryptoscan: Report this at https://github.com/csnp/cryptoscan/issues with the line shown.\n" +
		"cryptoscan: " + unreadStep
	for format, want := range map[string]string{"": want, "json": want, "sarif": want, "csv": want, "cbom": want, "text": ""} {
		var got strings.Builder
		writeUnanalyzedNotice(&got, format, files)
		if got.String() != want {
			t.Errorf("%q: got\n%s\nwant\n%s", format, got.String(), want)
		}
	}
}

// A file that was not analyzed fails every run with a threshold, wherever the
// threshold came from. One line on standard error says so when no finding
// does, and standard error names the file when the report on the screen does
// not name it.
func TestUnanalyzedFileFailsThresholdRuns(t *testing.T) {
	dir, files := t.TempDir(), t.TempDir()
	broken := filepath.Join(dir, "package.json")
	writeFixtureFile(t, broken, "{")
	writeFixtureFile(t, filepath.Join(dir, "plain.py"), "x = 1\n")
	rules := filepath.Join(files, "rules.yaml")
	writeFixtureFile(t, rules, "failOn: high\n")
	accepted := filepath.Join(files, "baseline.json")
	writeFixtureFile(t, accepted, `{"findings": []}`)
	report := filepath.Join(files, "report")

	const verdict = "cryptoscan: exit code 1: 1 file could not be analyzed.\n"
	for _, tt := range []struct {
		cmd   *cobra.Command
		args  []string
		code  int
		named bool
	}{
		{gateCmd, nil, 1, false},
		{gateCmd, []string{"--format", "json"}, 1, true},
		{gateCmd, []string{"--format", "sarif"}, 1, true},
		{scanCmd, []string{"--fail-on", "high"}, 1, false},
		{scanCmd, []string{"--config", rules}, 1, false},
		{scanCmd, []string{"--fail-on", "high", "--baseline", accepted}, 1, false},
		{scanCmd, []string{"--fail-on", "high", "--output", report}, 1, true},
		{scanCmd, []string{"--output", report}, 0, true},
		{scanCmd, nil, 0, false},
	} {
		got := runCommandWith(t, tt.cmd, dir, tt.args...)
		if got.err != "" || got.code != tt.code || strings.HasSuffix(got.stderr, verdict) != (tt.code == 1) ||
			strings.Contains(got.stderr, broken) != tt.named || strings.Contains(got.stdout, "cryptoscan: ") {
			t.Errorf("%s %v: error %q and exit code %d, want %d; standard error, which is to name the file: %v\n%s\nstandard output\n%s",
				tt.cmd.Name(), tt.args, got.err, got.code, tt.code, tt.named, got.stderr, got.stdout)
		}
	}

	// pqc lists what it finds and always exits 0, whatever failOn says.
	resetPipelineFlags(t)
	configFile = rules
	var code int
	stderr := captureStderr(func() { captureStdout(func() { code, _ = pqcTarget(pqcCmd, dir) }) })
	if code != 0 || strings.Contains(stderr, "exit code") {
		t.Errorf("pqc: exit code %d, want 0 and no word on it:\n%s", code, stderr)
	}

	// A finding below the threshold does not fail the run, so the line stays. A
	// finding at the threshold is reason enough.
	writeFixtureFile(t, filepath.Join(dir, "keys.go"),
		"package main\n\nimport \"crypto/rsa\"\n\nfunc keys() { rsa.GenerateKey(nil, 2048) }\n")
	for threshold, line := range map[string]bool{"critical": true, "high": false} {
		got := runCommandWith(t, gateCmd, dir, "--fail-on", threshold)
		if got.code != 1 || strings.Contains(got.stderr, "exit code") != line {
			t.Errorf("gate --fail-on %s with a HIGH finding: exit code %d, want 1, with a line on it: %v\n%s",
				threshold, got.code, line, got.stderr)
		}
	}
}

// A text report that goes to a file is not on the screen, and the screen said
// "Scan complete" and nothing of what the report lists.
func TestTextReportInFileListsOnStderr(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"app.min.js", "node_modules/a/index.js", "examples/app.py", "plain.py"} {
		writeFixtureFile(t, filepath.Join(dir, name), "x = 1\n")
	}
	report := filepath.Join(t.TempDir(), "report")
	for _, args := range [][]string{nil, {"--output", report}} {
		got := runCommandWith(t, scanCmd, dir, args...)
		for _, name := range []string{"app.min.js", "1 dependency directory was", "examples"} {
			if strings.Contains(got.stderr, name) != (args != nil) {
				t.Errorf("scan %v: standard error names %s: %v, want the opposite:\n%s", args, name, args == nil, got.stderr)
			}
		}
	}
}

// The lists people read stop at ten files. A report for a program has them all.
func TestProgramReportsNameUnanalyzedFiles(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 12; i++ {
		writeFixtureFile(t, filepath.Join(dir, fmt.Sprint(i), "package.json"), "{")
	}
	for format, entry := range map[string]string{"json": `"reason"`, "sarif": "File could not be analyzed"} {
		got := runCommandWith(t, gateCmd, dir, "--format", format)
		if n := strings.Count(got.stdout, entry); n != 12 || !strings.Contains(got.stderr, "  and 2 more, listed") {
			t.Errorf("%s: the report names %d files, want 12, and standard error 10:\n%s\n%s", format, n, got.stdout, got.stderr)
		}
	}
}

// A target that is one file is all there is to check, so gate fails when the
// file was not searched, because of what it holds or because of its name.
// --exclude accepts that, as the next step says, and so does ignore.files in a
// config file that --config names. In a scan of the file's directory, none of
// these files changes the exit code.
func TestGateFailsForATargetItDidNotSearch(t *testing.T) {
	const (
		kind   = "files of this kind are not scanned: "
		built  = "Scan the source these files were built from, or search them for algorithm names."
		docs   = "Scan documentation with --include-docs."
		piped  = "To scan this file all the same, pass it on standard input (on Linux and macOS: cryptoscan scan /dev/stdin < FILE)."
		byHand = "Check the dependency manifests for cryptography libraries by hand."
		accept = "To accept that a file is not scanned, pass its name to --exclude."
	)
	for name, tt := range map[string]struct{ content, reason, step string }{
		"app.js":       {strings.Repeat("var a = 1; ", 100), "minified or generated: its lines average 1100 bytes", built},
		"app.min.js":   {"md5.New()", "minified: the file name ends in .min.js", built},
		"app.js.map":   {"md5.New()", kind + "source map", built},
		"app.jar":      {"PK\x03\x04", kind + "binary file", built},
		"logo.png":     {"md5.New()", kind + "binary file", built},
		"README.md":    {"The old release used MD5.", kind + "documentation or text", docs},
		"notes.txt":    {"md5.New()", kind + "documentation or text", docs},
		"yarn.lock":    {"md5.New()", kind + "lock file", piped},
		"flake.lock":   {"md5.New()", kind + "lock file", piped},
		"app.py.bak":   {"md5.New()", kind + "backup or disabled copy", piped},
		"PKG-INFO":     {"md5.New()", kind + "package metadata", piped},
		"build.gradle": {"plugins { id 'java' }", "dependency manifest: the scanner does not read this format", byHand},
	} {
		resetPipelineFlags(t)
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		writeFixtureFile(t, path, tt.content+"\n")

		lines := path + "  " + tt.reason + "\n  " + tt.step + "\n  " + accept + "\n"
		for command, want := range map[string]int{"gate": 1, "scan": 0} {
			if out, code := reportAndCode(t, command, path); code != want || !strings.Contains(out, lines) {
				t.Errorf("%s: exit code %d, want %d and %q:\n%s", command, code, want, lines, out)
			}
		}

		rules := filepath.Join(t.TempDir(), "rules.yaml")
		writeFixtureFile(t, rules, "ignore:\n  files:\n    - "+name+"\n")
		for _, run := range []struct {
			target string
			args   []string
			says   string
		}{
			{path, []string{"--exclude", name}, "Nothing was checked"},
			{path, []string{"--config", rules}, "ignore.files kept 1 file out of the scan"},
			{dir, nil, "Nothing was checked"},
		} {
			got := runCommandWith(t, gateCmd, run.target, run.args...)
			if got.code != 0 || strings.Contains(got.stdout, "could not be analyzed") || !strings.Contains(got.stdout, run.says) {
				t.Errorf("gate %s %v: exit code %d, want 0, %q and no file that was not analyzed:\n%s",
					run.target, run.args, got.code, run.says, got.stdout)
			}
		}
	}

	// A target that is searched passes or fails for what it holds.
	for content, want := range map[string]int{"x = 1\n": 0, "import hashlib\nh = hashlib.md5(b\"a\")\n": 1} {
		path := filepath.Join(t.TempDir(), "app.py")
		writeFixtureFile(t, path, content)
		if got := runCommandWith(t, gateCmd, path); got.code != want || strings.Contains(got.stdout, "could not be analyzed") {
			t.Errorf("gate on app.py with %q: exit code %d, want %d and no file that was not analyzed:\n%s",
				content, got.code, want, got.stdout)
		}
	}
}
