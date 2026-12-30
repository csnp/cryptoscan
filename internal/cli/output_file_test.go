// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// chdirForTest changes the working directory to dir until the test ends.
func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatal(err)
		}
	})
}

// desSource creates a DES cipher, which is reported at CRITICAL, so gate fails
// on it at its default threshold.
const desSource = "from Crypto.Cipher import DES\n\n\n" +
	"def encrypt(key, data):\n" +
	"    cipher = DES.new(key, DES.MODE_ECB)\n" +
	"    return cipher.encrypt(data)\n"

// streamHeaderDES is desSource below the line a scan prints ahead of the
// findings it streams, so that it starts like a scan's text output.
const streamHeaderDES = "Scanning... (findings appear as discovered)\n" + desSource

// earlierText is what the tests put at the --output path before a run. It
// gives one CRITICAL finding, on its second line, under any name that is
// scanned.
const earlierText = "import hashlib\nold = hashlib.md5(b\"old\")\n"

// replacedNote is part of what a run says about a file that is at the --output
// path when the scan comes to it.
const replacedNote = "already existed"

// scanCommands are the commands that scan, with what runs each of them.
var scanCommands = map[*cobra.Command]func(*cobra.Command, string) (int, error){
	scanCmd: scanTarget, gateCmd: gateTarget, cbomCmd: cbomTarget, pqcCmd: pqcTarget,
}

// runAny runs any command that scans, as runCommandWith runs scan and gate.
func runAny(t *testing.T, cmd *cobra.Command, target string, args ...string) commandOutcome {
	t.Helper()
	reset := func() {
		for cmd := range scanCommands {
			cmd.Flags().VisitAll(func(f *pflag.Flag) {
				_ = f.Value.Set(f.DefValue)
				f.Changed = false
			})
		}
	}
	reset()
	t.Cleanup(reset)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("%s %s: %v", cmd.Name(), strings.Join(args, " "), err)
	}
	var out commandOutcome
	var err error
	out.stderr = captureStderr(func() {
		out.stdout = captureStdout(func() { out.code, err = scanCommands[cmd](cmd, target) })
	})
	if err != nil {
		t.Fatalf("%s %s: %v", cmd.Name(), strings.Join(args, " "), err)
	}
	return out
}

// readFile returns what the file at path holds.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// removeFile removes the file at path.
func removeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

// reportedAt returns the file and line of each finding in the JSON report
// at path, seen from dir.
func reportedAt(t *testing.T, dir, path string) []string {
	t.Helper()
	var report scanner.Results
	if err := json.Unmarshal([]byte(readFile(t, path)), &report); err != nil {
		t.Fatalf("%s is not a JSON report: %v", path, err)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	var places []string
	for _, f := range report.Findings {
		rel, err := filepath.Rel(root, f.File)
		if err != nil {
			t.Fatal(err)
		}
		places = append(places, fmt.Sprintf("%s:%d", filepath.ToSlash(rel), f.Line))
	}
	slices.Sort(places)
	return places
}

// volatileCBOM matches what two CBOMs of the same scan hold differently.
var volatileCBOM = regexp.MustCompile(`"(serialNumber|timestamp)": *"[^"]*"`)

// A file that is at the --output path when a run starts is scanned like any
// other file, and the run's report then replaces it. The report is the one that
// a file of another name with the same text gives, and so is the exit code. main
// left the file out, so what it held was not reported.
func TestFileAtTheOutputPathIsScannedThenReplaced(t *testing.T) {
	for _, run := range []struct {
		cmd  *cobra.Command
		args []string
	}{
		{scanCmd, []string{"--format", "json"}},
		{scanCmd, []string{"--format", "json", "--pretty", "--fail-on", "high"}},
		{scanCmd, []string{"--format", "sarif"}},
		{scanCmd, []string{"--format", "csv"}},
		{scanCmd, []string{"--format", "cbom"}},
		{scanCmd, []string{"--format", "text"}},
		{cbomCmd, nil},
	} {
		t.Run(strings.Join(append([]string{run.cmd.Name()}, run.args...), " "), func(t *testing.T) {
			chdirForTest(t, t.TempDir())
			args := append(slices.Clone(run.args), "--output", "findings.json")
			report := func(got commandOutcome) string {
				text := volatileCBOM.ReplaceAllString(readFile(t, "findings.json"), "$1")
				return normalizeScanOutput(scanOutcome{stdout: text, code: got.code})
			}

			writeFixtureFile(t, "previous.json", earlierText)
			control := runAny(t, run.cmd, ".", args...)
			want := report(control)
			if !strings.Contains(want, "previous.json") || control.stderr != "" {
				t.Fatalf("the report does not name the file with a finding, or the run was not silent:\n%s\n%s", want, control.stderr)
			}
			want = strings.ReplaceAll(want, "previous.json", "findings.json")
			removeFile(t, "previous.json")

			writeFixtureFile(t, "findings.json", earlierText)
			second := runAny(t, run.cmd, ".", args...)
			if got := report(second); got != want {
				t.Errorf("the report differs from the one for the same text in another file: %s", firstDifference(got, want))
			}
			if n := strings.Count(second.stderr, replacedNote); n != 1 {
				t.Errorf("standard error says %d times that findings.json %s, want once:\n%s", n, replacedNote, second.stderr)
			}
		})
	}
}

// The path itself decides nothing about files of that name in other folders,
// also when they start like a report, and a report that a run creates is not in
// its own findings.
func TestOnlyTheFileAtTheOutputPathIsReplaced(t *testing.T) {
	chdirForTest(t, t.TempDir())
	writeFixtureFile(t, "app.py", earlierText)
	writeFixtureFile(t, "old/findings.json", streamHeaderDES)

	for _, cmd := range []*cobra.Command{scanCmd, cbomCmd} {
		args := []string{"--output", "findings.json"}
		if cmd == scanCmd {
			args = append(args, "--format", "json")
		}
		got := runAny(t, cmd, ".", args...)
		report := readFile(t, "findings.json")
		if got.stderr != "" || strings.Count(report, "findings.json") == 0 {
			t.Errorf("%s with a new file at the --output path: want nothing on standard error and the findings in old/findings.json:\n%s\n%s",
				cmd.Name(), got.stderr, report)
		}
		if cmd == scanCmd {
			if places := reportedAt(t, ".", "findings.json"); !slices.Equal(places, []string{"app.py:2", "old/findings.json:6"}) {
				t.Errorf("scan with a new file at the --output path: findings at %q", places)
			}
		} else if locations := regexp.MustCompile(`"location": "[^"]*"`).FindAllString(report, -1); !slices.Equal(locations,
			[]string{`"location": "app.py"`, `"location": "old/findings.json"`}) {
			t.Errorf("cbom with a new file at the --output path: %q", locations)
		}
		if text := readFile(t, "old/findings.json"); text != streamHeaderDES {
			t.Errorf("%s changed old/findings.json to:\n%s", cmd.Name(), text)
		}
		removeFile(t, "findings.json")
	}
}

// The run says that the file was scanned and replaced, and how to keep reports
// out of later scans. Each way, run as the note gives it, ends with no note and
// with the first run's findings.
func TestNoteOnAReplacedFileGivesWaysThatWork(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no shell to read the arguments with")
	}
	for _, tt := range []struct {
		output   string
		own      string // the --exclude that every run has
		argument string // the --exclude that the note gives, as a shell reads it
	}{
		{"findings.json", "", "./findings.json"},
		{"reports/findings.json", "", "./reports/findings.json"},
		{"scan results.json", "", "'./scan results.json'"},
		{"it's [new] 1*.json", "", `'./it'\''s [[]new] 1[*].json'`},
		{"reports/$(date) & \"a\".log", "", `'./reports/$(date) & "a".log'`},
		// Of two --exclude flags the last one counts, so the note gives the
		// command's own patterns as well.
		{"findings.json", "*.old, lib/*", "'*.old, lib/*,./findings.json'"},
		// No pattern holds a comma, so the note has two ways.
		{"a, b.json", "", ""},
	} {
		for _, dir := range []string{".", "project"} {
			t.Run(dir+" "+tt.output+" "+tt.own, func(t *testing.T) {
				chdirForTest(t, t.TempDir())
				inside := filepath.Join(dir, tt.output)
				// The last two have the same name in another folder, and a
				// name that the pattern would match with its characters read
				// as wildcards.
				for _, name := range []string{"app.py", "lib/" + filepath.Base(tt.output), "it's n 1a.json"} {
					writeFixtureFile(t, filepath.Join(dir, name), earlierText)
				}
				if err := os.MkdirAll(filepath.Dir(inside), 0o755); err != nil {
					t.Fatal(err)
				}
				var own []string
				found := 3
				if tt.own != "" {
					own = []string{"--exclude", tt.own}
					found = 2
				}
				scan := func(report string, args ...string) (commandOutcome, []string) {
					t.Helper()
					args = append(slices.Clone(own), args...)
					got := runAny(t, scanCmd, dir, append(args, "--format", "json", "--output", report)...)
					return got, reportedAt(t, dir, report)
				}

				first, want := scan(inside)
				if len(want) != found || first.stderr != "" {
					t.Fatalf("first run: findings at %q, want %d, and on standard error:\n%s", want, found, first.stderr)
				}
				writeFixtureFile(t, inside, earlierText)
				second, places := scan(inside)
				if len(places) != found+1 {
					t.Errorf("second run: findings at %q, want %d", places, found+1)
				}
				note := "cryptoscan: " + inside + " already existed, so it was scanned like any other file. This run's report has replaced it.\n" +
					"cryptoscan: To keep reports out of your scans, delete that file and write reports outside the scanned folder"
				if tt.argument == "" {
					note += ".\n"
				} else {
					note += ", or scan with: --exclude " + tt.argument + "\n"
				}
				if second.stderr != note {
					t.Errorf("standard error of the second run:\n%swant:\n%s", second.stderr, note)
				}

				check := func(way string, got commandOutcome, places []string) {
					t.Helper()
					if got.stderr != "" || !slices.Equal(places, want) {
						t.Errorf("%s: findings at %q, want %q, and on standard error:\n%s", way, places, want, got.stderr)
					}
				}
				if tt.argument != "" {
					writeFixtureFile(t, inside, earlierText)
					read, err := exec.Command("sh", "-c", "printf %s "+tt.argument).Output()
					if err != nil {
						t.Fatal(err)
					}
					got, places := scan(inside, "--exclude", string(read))
					check("with --exclude", got, places)
				}
				removeFile(t, inside)
				got, places := scan(filepath.Join(t.TempDir(), "findings.json"))
				check("deleted, with the report outside the folder", got, places)
				got, places = scan(inside)
				check("deleted, with the report in the folder", got, places)
			})
		}
	}
}

// A target that is the file at the --output path is scanned and then replaced
// as well. No pattern can keep it out of that scan.
func TestNoteOnATargetThatTheReportReplaces(t *testing.T) {
	chdirForTest(t, t.TempDir())
	writeFixtureFile(t, "app.py", earlierText)
	got := runAny(t, scanCmd, "app.py", "--format", "json", "--output", "app.py")
	note := "cryptoscan: app.py already existed, so it was scanned like any other file. This run's report has replaced it.\n" +
		"cryptoscan: To keep a file that you scan, write the report to another path.\n"
	if places := reportedAt(t, ".", "app.py"); got.stderr != note || got.code != 1 || !slices.Equal(places, []string{"app.py:2"}) {
		t.Errorf("exit code %d, findings at %q, want 1 and app.py:2, and on standard error:\n%swant:\n%s", got.code, places, got.stderr, note)
	}
}

// The note is about a file that the run scanned. One that a rule kept out of
// the scan, or that is somewhere else, is replaced without a word, as before.
func TestNoNoteOnAReplacedFileThatWasNotScanned(t *testing.T) {
	for name, tt := range map[string]struct {
		output string
		args   []string
	}{
		"--exclude":                  {"findings.json", []string{"--exclude", "*.json"}},
		"--include":                  {"findings.json", []string{"--include", "*.py"}},
		"--max-depth":                {"reports/findings.json", []string{"--max-depth", "1"}},
		"ignore.files":               {"findings.json", []string{"--config", "rules/cryptoscan.yaml"}},
		"a kind that is not scanned": {"findings.txt", nil},
		"a folder that is left out":  {"dist/findings.json", nil},
		"outside the folder":         {"../findings.json", nil},
		"no regular file":            {os.DevNull, nil},
	} {
		t.Run(name, func(t *testing.T) {
			top := t.TempDir()
			dir := filepath.Join(top, "project")
			writeFixtureFile(t, filepath.Join(dir, "app.py"), earlierText)
			writeFixtureFile(t, filepath.Join(dir, "rules", "cryptoscan.yaml"), "ignore:\n  files:\n    - findings.json\n")
			chdirForTest(t, dir)
			if tt.output != os.DevNull {
				writeFixtureFile(t, tt.output, earlierText)
			}
			got := runAny(t, scanCmd, ".", append(tt.args, "--format", "json", "--output", tt.output)...)
			if strings.Contains(got.stderr, replacedNote) {
				t.Errorf("standard error speaks of a file that was not scanned:\n%s", got.stderr)
			}
			if tt.output != os.DevNull {
				if places := reportedAt(t, ".", tt.output); !slices.Equal(places, []string{"app.py:2"}) {
					t.Errorf("findings at %q, want app.py:2 alone", places)
				}
			}
		})
	}
}

// The scan of a repository names each file by its path in the repository. A
// file with that path in the working directory is not one that it scanned.
func TestNoNoteOnAReplacedFileWhenARepositoryIsScanned(t *testing.T) {
	isolateGit(t)
	const url = "https://git.example.invalid/csnp/app.git"
	cloneLocally(t, url)
	chdirForTest(t, t.TempDir())
	writeFixtureFile(t, "src/app.py", earlierText)
	got := runAny(t, scanCmd, url, "--format", "json", "--output", "src/app.py")
	if report := readFile(t, "src/app.py"); strings.Contains(got.stderr, replacedNote) || !strings.Contains(report, url) {
		t.Errorf("want a report on %s and no note on src/app.py:\n%s\n%s", url, got.stderr, report)
	}
}

// What is written to a device does not replace it.
func TestNoNoteOnADeviceThatIsBothTargetAndOutput(t *testing.T) {
	got := runAny(t, scanCmd, os.DevNull, "--format", "json", "--output", os.DevNull)
	if strings.Contains(got.stderr, replacedNote) {
		t.Errorf("standard error speaks of %s as replaced:\n%s", os.DevNull, got.stderr)
	}
}

// Nor does the run speak of a file that it left out for what it holds, that it
// could not read, or that its report did not replace.
func TestNoNoteOnAFileThatWasNotReadOrNotReplaced(t *testing.T) {
	for name, tt := range map[string]struct {
		held   string
		mode   os.FileMode
		denied int // how the mode keeps this user from opening the file, or -1
	}{
		"minified":           {strings.Repeat("x", 600) + "\n", 0o600, -1},
		"a line over 1 MB":   {strings.Repeat("x", 1<<20+1) + "\n", 0o600, -1},
		"a compiled program": {"\x7fELF\x02\x01\x01\x00\n" + earlierText, 0o600, -1},
		"not readable":       {earlierText, 0o200, os.O_RDONLY},
		"not writable":       {earlierText, 0o400, os.O_WRONLY},
	} {
		t.Run(name, func(t *testing.T) {
			chdirForTest(t, t.TempDir())
			writeFixtureFile(t, "findings.js", tt.held)
			if err := os.Chmod("findings.js", tt.mode); err != nil {
				t.Fatal(err)
			}
			if tt.denied >= 0 {
				if f, err := os.OpenFile("findings.js", tt.denied, 0); err == nil {
					f.Close()
					t.Skip("this user can open the file all the same")
				}
			}
			resetScanFlags(t)
			if err := scanCmd.ParseFlags([]string{"--format", "json", "--output", "findings.js"}); err != nil {
				t.Fatal(err)
			}
			var err error
			stderr := captureStderr(func() {
				captureStdout(func() { _, err = scanTarget(scanCmd, ".") })
			})
			if strings.Contains(stderr, replacedNote) || (err != nil) != (tt.denied == os.O_WRONLY) {
				t.Errorf("error %v, and on standard error:\n%s", err, stderr)
			}
		})
	}
}

// A file with more than one name in the scanned folder is scanned under each,
// by several workers at a time. The pattern names them all, in the same order
// on every run.
func TestNoteOnAReplacedFileNamesEachOfItsPaths(t *testing.T) {
	resetScanFlags(t)
	chdirForTest(t, t.TempDir())
	writeFixtureFile(t, "b.json", earlierText)
	info, err := os.Stat("b.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg scanner.Config
	r := watchOutputFile("b.json", &cfg)

	patterns := []string{"./b.json"}
	for i := 10; i < 40; i++ {
		patterns = append(patterns, fmt.Sprintf("./old/a%d.json", i))
	}
	read := make(chan bool)
	for _, pattern := range patterns {
		go func(path string) {
			cfg.OnFileRead(path, info)
			read <- true
		}(strings.TrimPrefix(pattern, "./"))
	}
	for range patterns {
		<-read
	}
	var note strings.Builder
	r.writeNote(&note, ".", ".")
	if end := "scan with: --exclude " + strings.Join(patterns, ",") + "\n"; !strings.HasSuffix(note.String(), end) {
		t.Errorf("the note:\n%swant it to end with:\n%s", note.String(), end)
	}

	// No pattern holds a comma. One for the other paths alone would leave the
	// next scan with this one, so the note gives none.
	cfg.OnFileRead("a,b.json", info)
	note.Reset()
	r.writeNote(&note, ".", ".")
	if !strings.HasSuffix(note.String(), "write reports outside the scanned folder.\n") {
		t.Errorf("the note, with a path that no pattern can name:\n%s", note.String())
	}
}

// Another program can put a file at the --output path, or change which one is
// there, while the scan runs. The note is about one that was there when the
// scan had read it.
func TestNoteOnTheFileThatIsAtTheOutputPathWhenItIsRead(t *testing.T) {
	chdirForTest(t, t.TempDir())
	var cfg scanner.Config
	r := watchOutputFile("findings.json", &cfg)
	stat := func(name string) os.FileInfo {
		t.Helper()
		writeFixtureFile(t, name, earlierText)
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		// Windows reads what tells a file from another when the two are first
		// compared, so compare this one while it is there.
		os.SameFile(info, info)
		return info
	}
	first, second := stat("findings.json"), stat("new.json")

	cfg.OnFileRead("new.json", second)
	if err := os.Rename("new.json", "findings.json"); err != nil {
		t.Fatal(err)
	}
	cfg.OnFileRead("findings.json", first)
	if len(r.paths) != 0 {
		t.Errorf("paths %q of files that are not at the --output path", r.paths)
	}
	cfg.OnFileRead("findings.json", second)
	if !slices.Equal(r.paths, []string{"findings.json"}) {
		t.Errorf("paths %q, want the file that came to the --output path", r.paths)
	}
}

// The path of an open descriptor does not tell on macOS which file it is, and
// a manifest is read by rules of its own. The note is about both all the same.
func TestNoteOnADescriptorAndOnAManifest(t *testing.T) {
	chdirForTest(t, t.TempDir())
	writeFixtureFile(t, "package.json", cryptoJSManifest)
	got := runAny(t, scanCmd, ".", "--format", "json", "--output", "package.json")
	if n := strings.Count(got.stderr, replacedNote); n != 1 {
		t.Errorf("a manifest: the note stands there %d times, want once:\n%s", n, got.stderr)
	}

	if _, err := os.Stat("/dev/fd"); err != nil {
		t.Skip("this system has no /dev/fd")
	}
	writeFixtureFile(t, "app.py", earlierText)
	file, err := os.Open("app.py")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	got = runAny(t, scanCmd, fmt.Sprintf("/dev/fd/%d", file.Fd()), "--format", "json", "--output", "app.py")
	if !strings.Contains(got.stderr, "app.py "+replacedNote) ||
		!strings.HasSuffix(got.stderr, "To keep a file that you scan, write the report to another path.\n") {
		t.Errorf("a descriptor: standard error:\n%s", got.stderr)
	}
}

// The progress line on a terminal goes on as it does without a file at the
// --output path.
func TestProgressIsShownWhenAFileIsAtTheOutputPath(t *testing.T) {
	fakeTerminal(t)
	chdirForTest(t, t.TempDir())
	writeFixtureFile(t, "findings.json", earlierText)
	got := runAny(t, scanCmd, ".", "--progress", "--output", "findings.json")
	if !strings.Contains(got.stdout, "1 file scanned | ") || strings.Count(got.stderr, replacedNote) != 1 {
		t.Errorf("want the progress line, and the note once:\n%s\n%s", got.stdout, got.stderr)
	}
}

// No option brings back what every command now does: --include-reports is
// refused before anything is scanned or printed.
func TestIncludeReportsIsAnUnknownFlag(t *testing.T) {
	dir := writeFixture(t, "app.py", "x = 1\n")
	report := regexp.MustCompile(`SCAN RESULTS|QUANTUM READINESS|bomFormat|canning\.\.\.`)
	for cmd := range scanCommands {
		out, err := runCLI(t, cmd.Name(), dir, "--include-reports")
		if err == nil || err.Error() != "unknown flag: --include-reports" || report.MatchString(out) {
			t.Errorf("%s --include-reports: err = %v, want unknown flag: --include-reports, and no scan:\n%s", cmd.Name(), err, out)
		}
	}
}

// gate failed on a Python file that creates a DES cipher and passed the same
// file below the line that a scan prints first. Every command reads it now.
func TestEveryCommandReadsAFileThatStartsLikeScanOutput(t *testing.T) {
	dir := writeFixture(t, "legacy.py", streamHeaderDES)
	for cmd, args := range map[*cobra.Command][]string{
		gateCmd: {"--format", "json"},
		scanCmd: {"--format", "json", "--fail-on", "high"},
		cbomCmd: nil,
		pqcCmd:  {"--format", "json"},
	} {
		got := runAny(t, cmd, dir, args...)
		code := 0
		if cmd == gateCmd || cmd == scanCmd {
			code = 1
		}
		if got.code != code || !strings.Contains(got.stdout, `"DES"`) || got.stderr != "" {
			t.Errorf("%s: exit code %d, want %d, the DES cipher and nothing on standard error:\n%s\n%s",
				cmd.Name(), got.code, code, got.stdout, got.stderr)
		}
	}
}

// scan and gate print findings while they scan. When that goes to a file in the
// folder they scan, as in "cryptoscan scan . > zz.log", they scan what the file
// held when they began and not what they print. 1.5.0 reported findings in its
// own output, another number of them on every run.
func TestARunDoesNotScanWhatItPrints(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 80; i++ {
		writeFixtureFile(t, filepath.Join(dir, fmt.Sprintf("f%02d.py", i)), earlierText)
	}
	saved := filepath.Join(dir, "zz.log")
	for _, cmd := range []*cobra.Command{scanCmd, gateCmd} {
		for held, want := range map[string]int{"": 0, earlierText: 1} {
			writeFixtureFile(t, saved, held)
			file, err := os.OpenFile(saved, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			terminal := os.Stdout
			os.Stdout = file
			resetScanFlags(t)
			resetGateFlags(t)
			_, err = scanCommands[cmd](cmd, dir)
			os.Stdout = terminal
			file.Close()
			if err != nil {
				t.Fatal(err)
			}
			_, report, found := strings.Cut(strings.TrimPrefix(readFile(t, saved), held), "CRYPTOGRAPHIC SCAN RESULTS")
			if !found {
				t.Fatalf("%s printed no report", cmd.Name())
			}
			places := regexp.MustCompile(`zz\.log(:\d+|  )`).FindAllString(report, -1)
			slices.Sort(places)
			if places = slices.Compact(places); len(places) != want || want == 1 && places[0] != "zz.log:2" {
				t.Errorf("%s into a file that held %d bytes: the report names %q, want %d place in what the file held",
					cmd.Name(), len(held), places, want)
			}
		}
	}
}
