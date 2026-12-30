// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/csnp/cryptoscan/pkg/scanner"
	"github.com/spf13/cobra"
)

// md5Call is a source file with one finding, which is CRITICAL.
const md5Call = "import hashlib\nh = hashlib.md5(b\"a\")\n"

// runAnyWith runs any of the commands that scan, as runCommandWith runs scan
// and gate. The flags of cbom and pqc are bound to the variables of scan's.
func runAnyWith(t *testing.T, cmd *cobra.Command, target string, args ...string) commandOutcome {
	t.Helper()
	if cmd == scanCmd || cmd == gateCmd {
		return runCommandWith(t, cmd, target, args...)
	}
	resetScanFlags(t)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("%s %s: %v", cmd.Name(), strings.Join(args, " "), err)
	}
	run := cbomTarget
	if cmd == pqcCmd {
		run = pqcTarget
	}
	var out commandOutcome
	var err error
	out.stderr = captureStderr(func() {
		out.stdout = captureStdout(func() {
			out.code, err = run(cmd, target)
		})
	})
	if err != nil {
		out.err = err.Error()
	}
	return out
}

// fixtureTree writes source to each of the files named, in a new directory.
func fixtureTree(t *testing.T, source string, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range files {
		writeFixtureFile(t, filepath.Join(dir, name), source)
	}
	return dir
}

// scanCounts is the part of a JSON report that these tests read.
type scanCounts struct {
	FilesScanned int `json:"filesScanned"`
	Summary      struct {
		Total    int `json:"totalFindings"`
		Withheld int `json:"documentationSuppressedCount"`
	} `json:"summary"`
}

// countsOf scans target with args and returns what the JSON report counts.
func countsOf(t *testing.T, target string, args ...string) scanCounts {
	t.Helper()
	out := runScanWith(t, target, append([]string{"--format", "json"}, args...)...)
	var counts scanCounts
	if err := json.Unmarshal([]byte(out.stdout), &counts); err != nil {
		t.Fatalf("scan %v: not JSON: %v\n%s", args, err, out.stdout)
	}
	return counts
}

// commandRun is a command that scans, with the arguments of one of the ways in
// which it gives its report.
type commandRun struct {
	cmd  *cobra.Command
	args []string
}

// textOnScreen are the runs that print a text report on the screen, and
// otherFormats all others. {file} stands for a file outside the scanned
// directory.
var (
	textOnScreen = []commandRun{
		{scanCmd, []string{"--no-color"}},
		{scanCmd, []string{"--no-color", "--stream=false"}},
		{gateCmd, []string{"--no-color"}},
		{pqcCmd, []string{"--no-color"}},
	}
	otherFormats = []commandRun{
		{scanCmd, []string{"--format", "json"}},
		{scanCmd, []string{"--format", "sarif"}},
		{scanCmd, []string{"--format", "csv"}},
		{scanCmd, []string{"--format", "cbom"}},
		{scanCmd, []string{"--no-color", "--stream=false", "--output", "{file}"}},
		{gateCmd, []string{"--format", "json"}},
		{gateCmd, []string{"--format", "sarif"}},
		{cbomCmd, nil},
		{cbomCmd, []string{"--output", "{file}"}},
		{pqcCmd, []string{"--format", "json"}},
	}
)

// checkStderr runs r on target with more arguments and checks what it says on
// standard error, to the letter. It returns what the run printed.
func (r commandRun) checkStderr(t *testing.T, target string, more []string, want string) string {
	t.Helper()
	var args []string
	for _, arg := range append(append(args, r.args...), more...) {
		args = append(args, strings.ReplaceAll(arg, "{file}", filepath.Join(t.TempDir(), "report")))
	}
	out := runAnyWith(t, r.cmd, target, args...)
	if out.stderr != want || out.err != "" {
		t.Errorf("%s %v (error %q) says on standard error\n%s\nwant\n%s", r.cmd.Name(), args, out.err, out.stderr, want)
	}
	return out.stdout
}

// checkSays runs every command that scans on target, in each way it gives its
// report. A text report on the screen says each of want, on lines of its own.
// Every other run says them on standard error, in this order, and no run says
// anything else there.
func checkSays(t *testing.T, target string, args []string, want ...string) {
	t.Helper()
	notices := ""
	for _, line := range want {
		notices += "cryptoscan: " + line + "\n"
	}
	for _, run := range otherFormats {
		run.checkStderr(t, target, args, notices)
	}
	for _, run := range textOnScreen {
		out := run.checkStderr(t, target, args, "")
		// The report has the sentence that names a flag on the next line.
		text := strings.NewReplacer("\n  Scan ", " Scan ", "\n  Show ", " Show ").Replace(out)
		for _, line := range want {
			if !strings.Contains(text, "  "+line+"\n") {
				t.Errorf("%s %v %v does not say %q:\n%s", run.cmd.Name(), run.args, args, line, out)
			}
		}
	}
}

// checkFlagRow checks that docs/commands.md lists a flag of gate, cbom or pqc
// with the words of its help. TestCommandsDocScanFlagsMatchHelp does so for the
// flags of scan.
func checkFlagRow(t *testing.T, cmd *cobra.Command, flag, usage string) {
	t.Helper()
	data, err := os.ReadFile(commandsDoc)
	if err != nil {
		t.Fatal(err)
	}
	_, block, _ := strings.Cut(string(data), "\ncryptoscan "+cmd.Name()+" [path or URL] [flags]\n")
	block, _, _ = strings.Cut(block, "\n```\n")
	row := regexp.MustCompile(`(?m)^ +` + regexp.QuoteMeta(flag) + ` +` + regexp.QuoteMeta(usage) + `$`)
	if cmd != scanCmd && !row.MatchString(block) {
		t.Errorf("docs/commands.md: the flags of %s have no row for %s with the words of its help:\n%s", cmd.Name(), flag, block)
	}
}

// Documentation could be scanned from a Go program only: no command had a flag
// for it. Every command that scans takes one, with the same help, since each of
// them says how many documents it left out.
func TestIncludeDocsOnEveryCommandThatScans(t *testing.T) {
	documents := fixtureTree(t, md5Call, "docs/app.py", "README.md")
	named := fixtureTree(t, md5Call, "api-docs/app.py")
	for _, cmd := range []*cobra.Command{scanCmd, gateCmd, cbomCmd, pqcCmd} {
		f := cmd.Flags().Lookup("include-docs")
		if f == nil {
			t.Errorf("%s has no --include-docs flag", cmd.Name())
			continue
		}
		if f.Usage != includeDocsUsage || f.DefValue != "false" || f.Shorthand != "" {
			t.Errorf("%s --include-docs: usage %q, default %s, short form %q; want %q, false and none",
				cmd.Name(), f.Usage, f.DefValue, f.Shorthand, includeDocsUsage)
		}
		checkFlagRow(t, cmd, "--include-docs", includeDocsUsage)
		for _, dir := range []string{documents, named} {
			if out := runAnyWith(t, cmd, dir); strings.Contains(out.stdout, "MD5") {
				t.Errorf("%s reports what documentation holds:\n%s", cmd.Name(), out.stdout)
			}
			out := runAnyWith(t, cmd, dir, "--include-docs")
			if !strings.Contains(out.stdout, "MD5") {
				t.Errorf("%s --include-docs does not report what documentation holds:\n%s", cmd.Name(), out.stdout)
			}
			for _, said := range []string{"--include-docs", "not scanned", "named as documentation"} {
				if strings.Contains(out.stdout+out.stderr, said) {
					t.Errorf("%s --include-docs says %q:\n%s%s", cmd.Name(), said, out.stdout, out.stderr)
				}
			}
		}
	}

	// --verbose shows findings of other kinds, and does not scan more files.
	if got := countsOf(t, documents, "--verbose"); got.FilesScanned != 0 {
		t.Errorf("scan --verbose scanned %d files of documentation, want 0", got.FilesScanned)
	}
}

// --include took the names of files only, so a pattern with a folder in it
// scanned nothing. Its help says what a pattern can be, in the same words on
// each command that has the flag.
func TestIncludeOnEveryCommandThatHasIt(t *testing.T) {
	for _, cmd := range []*cobra.Command{scanCmd, cbomCmd, pqcCmd} {
		f := cmd.Flags().Lookup("include")
		if f == nil || f.Usage != includeUsage || f.Shorthand != "i" {
			t.Errorf("%s --include: %+v, want the usage %q", cmd.Name(), f, includeUsage)
		}
		checkFlagRow(t, cmd, "-i, --include string", includeUsage)
	}
	for _, example := range []string{"*.go", "src/*", "cmd/**/*.go", "--exclude", "(*.js, **/*.js) matches file names only"} {
		if !strings.Contains(includeUsage, example) {
			t.Errorf("the help of --include does not give %s: %s", example, includeUsage)
		}
	}
	if !strings.Contains(excludeUsage, " ** ") {
		t.Errorf("the help of --exclude does not say what ** stands for: %s", excludeUsage)
	}
	// A gate on part of a directory would pass what it did not look at.
	if gateCmd.Flags().Lookup("include") != nil {
		t.Error("gate has an --include flag")
	}

	const inSrc, deep, other = "src/app.py", "src/a/b/deep.py", "lib/other.py"
	dir := fixtureTree(t, md5Call, inSrc, deep, other)
	for pattern, want := range map[string][]string{
		"src/*":              {inSrc, deep},
		"src/**/*.py":        {inSrc, deep},
		"src/app.py":         {inSrc},
		"lib/*, src/a/**/*":  {deep, other},
		"**/*.py":            {inSrc, deep, other},
		"src/a/b/*,other.py": {deep, other},
	} {
		if got := countsOf(t, dir, "--include", pattern); got.FilesScanned != len(want) {
			t.Errorf("scan --include %q: %d files scanned, want %d", pattern, got.FilesScanned, len(want))
		}
		var view pqcJSONView
		out := runAnyWith(t, pqcCmd, dir, "--format", "json", "--include", pattern)
		if err := json.Unmarshal([]byte(out.stdout), &view); err != nil || view.FilesScanned == nil || *view.FilesScanned != len(want) {
			t.Errorf("pqc --include %q: want %d files scanned (error %v):\n%s", pattern, len(want), err, out.stdout)
		}
		out = runAnyWith(t, cbomCmd, dir, "--include", pattern)
		for _, file := range []string{inSrc, deep, other} {
			wanted := strings.Contains(strings.Join(want, "\n"), file)
			if got := strings.Contains(out.stdout, file); got != wanted {
				t.Errorf("cbom --include %q: %s in the inventory: %v, want %v", pattern, file, got, wanted)
			}
		}
	}
}

// Files left out for their names were in no count of any report.
func TestEveryCommandCountsFilesByKind(t *testing.T) {
	dir := fixtureTree(t, md5Call, "app.py", "README.md", "logo.png", "yarn.lock", "flake.lock")
	checkSays(t, dir, nil,
		"4 files were not scanned because of their kind (documentation or text: 1, binary file: 1, lock file: 2). Scan documentation with --include-docs.")
	checkSays(t, dir, []string{"--exclude", "*.md,*.png,yarn.lock"},
		"1 file was not scanned because of its kind (lock file: 1).")
	checkSays(t, dir, []string{"--exclude", "*.md,*.png,*.lock"})
}

// Findings in files whose path names them as documentation were dropped
// without a word.
func TestEveryCommandCountsWithheldFindings(t *testing.T) {
	const words = " withheld because the file or folder is named as documentation, such as api-docs. Show them with --include-docs."
	dir := fixtureTree(t, md5Call, "api-docs/app.py")
	checkSays(t, dir, nil, "1 finding"+words)

	dir = fixtureTree(t, md5Call, "api-docs/app.py", "src/user_docs/app.py", "src/app.py")
	checkSays(t, dir, nil, "2 findings"+words)
	if got := countsOf(t, dir); got.Summary.Withheld != 2 || got.Summary.Total != 1 {
		t.Errorf("%d findings withheld and %d reported, want 2 and 1", got.Summary.Withheld, got.Summary.Total)
	}
	if got := countsOf(t, dir, "--include-docs"); got.Summary.Withheld != 0 || got.Summary.Total != 3 {
		t.Errorf("with --include-docs, %d findings withheld and %d reported, want 0 and 3", got.Summary.Withheld, got.Summary.Total)
	}
}

// A command on one file named like sign_docs.py found MD5 in it, withheld the
// finding for that name and exited 0, so a step that checks each changed file
// passed on it. Findings are withheld in a scan of a directory only.
func TestGateFailsOnTargetNamedLikeDocs(t *testing.T) {
	dir := fixtureTree(t, md5Call, "sign_docs.py")
	target := filepath.Join(dir, "sign_docs.py")
	for _, run := range []struct {
		cmd  *cobra.Command
		args []string
		code int
	}{
		{gateCmd, nil, 1},
		{gateCmd, []string{"--fail-on", "info"}, 1},
		{scanCmd, []string{"--stream=false"}, 1},
		{scanCmd, []string{"--stream=false", "--fail-on", "info"}, 1},
		{cbomCmd, nil, 0},
		{pqcCmd, nil, 0},
	} {
		out := runAnyWith(t, run.cmd, target, run.args...)
		if out.code != run.code || out.err != "" || !strings.Contains(out.stdout, "MD5") || strings.Contains(out.stdout+out.stderr, "withheld") {
			t.Errorf("%s sign_docs.py %v: exit code %d (error %q), want %d, a finding of MD5 and none withheld:\n%s%s",
				run.cmd.Name(), run.args, out.code, out.err, run.code, out.stdout, out.stderr)
		}
	}
	checkSays(t, dir, nil,
		"1 finding withheld because the file or folder is named as documentation, such as api-docs. Show them with --include-docs.")
	if out := runAnyWith(t, gateCmd, dir); out.code != 0 || out.err != "" {
		t.Errorf("gate on its directory: exit code %d (error %q), want 0", out.code, out.err)
	}
}

// Only the text report said that a scan had read no files, so a gate that
// writes JSON or SARIF passed on an empty checkout without a word.
func TestEveryFormatSaysNothingWasScanned(t *testing.T) {
	nothing := func(dir string) string { return "Nothing was checked: no files were scanned under " + dir }

	empty := t.TempDir()
	checkSays(t, empty, nil, nothing(empty))

	left := fixtureTree(t, md5Call, "vendor/app.py", "README.md")
	checkSays(t, left, nil, nothing(left),
		"1 file in 1 directory was not scanned (default rules: vendor). Scan them with --include-skipped.",
		"1 file was not scanned because of its kind (documentation or text: 1). Scan documentation with --include-docs.")

	app := fixtureTree(t, "x = 1\n", "app.py")
	checkSays(t, app, nil)

	// The text report has a block on the config file. Where it is not on the
	// screen, a sentence gives what the file kept out, if that was all.
	rules := filepath.Join(t.TempDir(), "rules.yaml")
	writeFixtureFile(t, rules, "ignore:\n  files:\n    - app.py\n")
	config := []string{"--config", rules}
	for _, run := range otherFormats {
		run.checkStderr(t, app, config,
			"cryptoscan: "+nothing(app)+"\ncryptoscan: ignore.files in "+rules+" kept 1 file out of the scan.\n")
	}
	checkSays(t, fixtureTree(t, "x = 1\n", "app.py", "main.py"), config)

	// It is the first line, also when the only file could not be read.
	locked := fixtureTree(t, md5Call, "app.py")
	lockPath(t, filepath.Join(locked, "app.py"))
	for _, run := range otherFormats[:4] {
		first, rest, _ := strings.Cut(runAnyWith(t, run.cmd, locked, run.args...).stderr, "\n")
		if first != "cryptoscan: "+nothing(locked) || !strings.Contains(rest, "could not be analyzed") {
			t.Errorf("%s %v says on standard error\n%s\n%s\nwant first that nothing was checked, and then what could not be analyzed",
				run.cmd.Name(), run.args, first, rest)
		}
	}
}

// The counts are information. A gate fails for a finding, or for a file that
// could not be read.
func TestWhatIsLeftOutByNameDoesNotFailAGate(t *testing.T) {
	dir := fixtureTree(t, md5Call, "README.md", "docs/app.py", "api-docs/app.py", "yarn.lock", "logo.png", "vendor/app.py")
	for _, run := range []commandRun{
		{scanCmd, []string{"--stream=false", "--fail-on", "info"}},
		{gateCmd, []string{"--fail-on", "info"}},
	} {
		if out := runAnyWith(t, run.cmd, dir, run.args...); out.code != 0 || out.err != "" {
			t.Errorf("%s %v: exit code %d (error %q), want 0", run.cmd.Name(), run.args, out.code, out.err)
		}
		args := append([]string{"--include-docs"}, run.args...)
		if out := runAnyWith(t, run.cmd, dir, args...); out.code != 1 || out.err != "" {
			t.Errorf("%s %v: exit code %d (error %q), want 1", run.cmd.Name(), args, out.code, out.err)
		}
	}
}

// A vendor directory without read permission counted as an empty one, and the
// report on the tree had a green check mark and no word of it. The scan was not
// asked to read the directory, so it fails no gate.
func TestUnlistedDefaultDirectoryIsNamed(t *testing.T) {
	dir := fixtureTree(t, "x = 1\n", "app.py", "vendor/lib.py")
	lockPath(t, filepath.Join(dir, "vendor"))
	checkSays(t, dir, nil, "1 directory left out by default could not be read, so its files could not be counted: vendor")
	for _, run := range []commandRun{{scanCmd, []string{"--stream=false"}}, {gateCmd, nil}} {
		args := append([]string{"--fail-on", "info"}, run.args...)
		if out := runAnyWith(t, run.cmd, dir, args...); out.code != 0 || out.err != "" {
			t.Errorf("%s %v: exit code %d (error %q), want 0", run.cmd.Name(), args, out.code, out.err)
		}
	}
}

// The sample in docs/configuration.md names vendor and testdata under
// ignore.files. With it, no report had a word of them, and the text report said
// that the config file kept no files out of the scan.
func TestDirectoryInConfigFileTooIsCounted(t *testing.T) {
	dir := fixtureTree(t, md5Call, "app.py", "vendor/lib.py", "testdata/a.py", "testdata/b.py")
	rules := filepath.Join(t.TempDir(), "rules.yaml")
	writeFixtureFile(t, rules, "ignore:\n  files:\n    - \"vendor/*\"\n    - \"testdata/*\"\n")
	checkSays(t, dir, []string{"--config", rules},
		"3 files in 2 directories were not scanned (default rules: testdata, vendor). Scan them with --include-skipped.")
}

// The findings withheld for their path go through a baseline as the reported
// ones do: what the baseline accepts is not in the report with --include-docs
// either.
func TestBaselineAcceptsWithheldFindings(t *testing.T) {
	const both = md5Call + "s = hashlib.sha1(b\"a\")\n"
	dir := fixtureTree(t, both, "app.py", "api-docs/app.py")
	folder := t.TempDir()
	every, reported := filepath.Join(folder, "every.json"), filepath.Join(folder, "reported.json")
	runScanWith(t, dir, "--format", "json", "--output", every, "--include-docs")
	runScanWith(t, dir, "--format", "json", "--output", reported)

	check := func(baseline string, more []string, wantNew, wantWithheld int) {
		t.Helper()
		args := append([]string{"--baseline", baseline}, more...)
		if got := countsOf(t, dir, args...); got.Summary.Total != wantNew || got.Summary.Withheld != wantWithheld {
			t.Errorf("scan %v: %d findings and %d withheld, want %d and %d", args, got.Summary.Total, got.Summary.Withheld, wantNew, wantWithheld)
		}
		args = append(args, "--include-docs")
		if got := countsOf(t, dir, args...); got.Summary.Total != wantNew+wantWithheld || got.Summary.Withheld != 0 {
			t.Errorf("scan %v: %d findings and %d withheld, want %d and 0", args, got.Summary.Total, got.Summary.Withheld, wantNew+wantWithheld)
		}
	}
	check(every, nil, 0, 0)
	check(reported, nil, 0, 2)

	// What the config file removes is in neither number.
	rules := filepath.Join(folder, "rules.yaml")
	writeFixtureFile(t, rules, "ignore:\n  patterns:\n    - \"MD5-*\"\n")
	check(every, []string{"--config", rules}, 0, 0)
	check(reported, []string{"--config", rules}, 0, 1)

	// One finding more in the documentation is counted in the report, and does
	// not fail the run.
	writeFixtureFile(t, filepath.Join(dir, "api-docs", "app.py"), both+"c = DES.new(k, DES.MODE_ECB)\n")
	check(every, nil, 0, 1)
	out := runScanWith(t, dir, "--no-color", "--stream=false", "--fail-on", "info", "--baseline", every)
	if out.code != 0 || !strings.Contains(out.stdout, "  1 finding withheld because") {
		t.Errorf("exit code %d, want 0 and a word on the withheld finding:\n%s", out.code, out.stdout)
	}
}

// A baseline written by 1.4.0 does not say which directory was scanned, so one
// entry can fit two files. The finding in the report has it, and the withheld
// one is new, as it is in the report with --include-docs.
func TestWithheldFindingTakesNoReportedEntry(t *testing.T) {
	old, root := t.TempDir(), t.TempDir()
	finding := func(elem ...string) scanner.Finding {
		return scanner.Finding{PatternID: "MD5-001", File: filepath.Join(elem...), Match: "hashlib.md5("}
	}
	b := &baseline{ScanTarget: ".", Findings: []scanner.Finding{finding(old, "api-docs", "app.py")}}
	reported, withheld := []scanner.Finding{finding(root, "app.py")}, finding(root, "api-docs", "app.py")
	results := &scanner.Results{
		Metadata:              map[string]string{scanner.MetadataScanRoot: root},
		DocumentationWithheld: []scanner.WithheldFinding{{File: withheld.File, PatternID: withheld.PatternID, Source: withheld.Match}},
	}
	added := len(filterNewFindings(append(reported, withheld), root, b)) - len(filterNewFindings(reported, root, b))
	if n := countWithheldDocumentation(reported, results, b); n != 1 || added != 1 {
		t.Errorf("%d withheld findings are new, and --include-docs adds %d, want 1", n, added)
	}
}

// On a terminal, the line that ends a scan which could not read a file had the
// green check mark of one that read them all.
func TestScanCompleteLineSaysWhatIsUnread(t *testing.T) {
	footer := func(tally streamTally, useColor bool) string {
		return captureStdout(func() { printScanningFooter(tally, 16*time.Millisecond, useColor) })
	}
	const unread = "2 files and 1 directory could not be analyzed"
	for files, want := range map[int]string{
		3: "\n  Scan complete, but " + unread + ": 2 findings in 3 files (16ms)\n",
		0: "\n  Scan complete, but " + unread + ": 2 findings in 0 files (16ms)\n  Nothing was checked: no files were scanned under /repo\n",
	} {
		tally := streamTally{listed: 2, unique: 2, reported: 2, files: files, target: "/repo", unanalyzed: unread}
		if got := footer(tally, false); !strings.Contains(got, want) {
			t.Errorf("%d files: the line is\n%s\nwant\n%s", files, got, want)
		}
		got := footer(tally, true)
		if !strings.Contains(got, "\n\033[33m\033[1m  ! Scan complete, but "+unread+"\033[0m: 2 findings in ") ||
			strings.Contains(got, "\u2713") || strings.Contains(got, "\033[32m") {
			t.Errorf("%d files: the line in color is not yellow, or has a check mark:\n%q", files, got)
		}
	}

	fakeTerminal(t)
	t.Setenv("NO_COLOR", "")
	dir := fixtureTree(t, md5Call, "app.py", "locked.py")
	if out := runScanWith(t, dir); !strings.Contains(out.stdout, "\u2713 Scan complete") {
		t.Errorf("a scan that read every file has no check mark:\n%s", out.stdout)
	}
	lockPath(t, filepath.Join(dir, "locked.py"))
	for _, args := range [][]string{nil, {"--no-color"}} {
		out := runScanWith(t, dir, args...)
		_, line, _ := strings.Cut(out.stdout, "Scan complete")
		if !strings.HasPrefix(line, ", but 1 file could not be analyzed") || strings.Contains(out.stdout, "\u2713 Scan complete") {
			t.Errorf("scan %v does not say that a file could not be read: Scan complete%s", args, firstLines(line, 2))
		}
	}
}

// A text report that goes to a file holds the counts as well.
func TestTextReportInFileCountsLeftOut(t *testing.T) {
	dir := fixtureTree(t, md5Call, "app.py", "yarn.lock", "api-docs/app.py")
	file := filepath.Join(t.TempDir(), "report.txt")
	runScanWith(t, dir, "--no-color", "--output", file)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\n  1 file was not scanned because of its kind (lock file: 1).\n",
		"\n  1 finding withheld because the file or folder is named as documentation",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the report lacks %q:\n%s", want, data)
		}
	}
}
