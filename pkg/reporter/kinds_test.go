// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/analyzer"
	"github.com/csnp/cryptoscan/pkg/scanner"
)

// threeKinds is what a scan reports of a directory with documentation, images
// and lock files in it.
var threeKinds = []scanner.SkippedKind{
	{Kind: "documentation or text", Files: 41},
	{Kind: "binary file", Files: 12},
	{Kind: "lock file", Files: 4},
}

// oneLockFile is the same for a directory that has only a lock file to leave
// out.
var oneLockFile = []scanner.SkippedKind{{Kind: "lock file", Files: 1}}

const (
	threeKindsLine  = "57 files were not scanned because of their kind (documentation or text: 41, binary file: 12, lock file: 4)."
	oneLockFileLine = "1 file was not scanned because of its kind (lock file: 1)."
	scanDocsLine    = "Scan documentation with --include-docs."
	showDocsLine    = "Show them with --include-docs."
)

// textAndPQC returns the text report and the pqc view of results.
func textAndPQC(t *testing.T, results *scanner.Results, color bool) map[string]string {
	t.Helper()
	report, err := NewTextReporter(color).Generate(results)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	view, err := NewPQCReporter(color).Generate(results)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	return map[string]string{"the text report": report, "the pqc view": view}
}

// A report said nothing of the files a scan had left out for their names, so
// one on a directory full of them read as a clean one. The text report and the
// pqc view say how many there are, and how to scan the documentation among
// them.
func TestTextReportsCountTheFilesOfEachKind(t *testing.T) {
	for name, tt := range map[string]struct {
		kinds []scanner.SkippedKind
		want  string
	}{
		"three kinds": {threeKinds, "  " + threeKindsLine + "\n  " + scanDocsLine + "\n"},
		"a lock file": {oneLockFile, "  " + oneLockFileLine + "\n"},
		"one document": {[]scanner.SkippedKind{{Kind: "documentation or text", Files: 1}},
			"  1 file was not scanned because of its kind (documentation or text: 1).\n  " + scanDocsLine + "\n"},
	} {
		results := pqcTestResults()
		results.SkippedKinds = tt.kinds
		checkPQCViewLists(t, results, tt.want)

		hints := strings.Count(tt.want, scanDocsLine)
		for where, out := range textAndPQC(t, results, false) {
			if strings.Count(out, "\n\n"+tt.want+"\n") != 1 || strings.Count(out, "--include-docs") != hints {
				t.Errorf("%s: %s does not have %q once after an empty line, or names the flag elsewhere:\n%s", name, where, tt.want, out)
			}
		}
		lines := strings.SplitAfterN(tt.want, "\n", 2)
		for where, out := range textAndPQC(t, results, true) {
			if want := colorYellow + lines[0] + colorReset + lines[1]; !strings.Contains(out, want) {
				t.Errorf("%s: %s in color lacks %q:\n%q", name, where, want, out)
			}
		}
	}

	for _, none := range [][]scanner.SkippedKind{nil, {}} {
		results := pqcTestResults()
		results.SkippedKinds = none
		for where, out := range textAndPQC(t, results, false) {
			if strings.Contains(out, "because of") || strings.Contains(out, "--include-docs") {
				t.Errorf("%s speaks of files left out when there are none:\n%s", where, out)
			}
		}
	}
}

// A scan that left out every file has no findings and no list, and the counts
// are what explains it.
func TestTextReportsWithoutFilesCountKinds(t *testing.T) {
	results := &scanner.Results{
		ScanTarget:     "/repo/docs",
		SkippedKinds:   threeKinds,
		MigrationScore: analyzer.CalculateMigrationScore(nil),
	}
	for where, out := range textAndPQC(t, results, false) {
		for _, want := range []string{"  " + NothingScanned("/repo/docs") + "\n", "  " + threeKindsLine + "\n"} {
			if strings.Count(out, want) != 1 {
				t.Errorf("%s does not have %q once:\n%s", where, want, out)
			}
		}
	}
}

// The findings withheld because of the names in a file's path were dropped
// without a word. The text report and the pqc view give their number, beside
// that of the narrative matches.
func TestTextReportsCountWithheldFindings(t *testing.T) {
	const words = " withheld because the file or folder is named as documentation, such as api-docs.\n"
	for n, want := range map[int]string{
		1:  "  1 finding" + words + "  " + showDocsLine + "\n",
		12: "  12 findings" + words + "  " + showDocsLine + "\n",
	} {
		results := pqcTestResults()
		results.Summary.DocumentationSuppressed = n
		for where, out := range textAndPQC(t, results, false) {
			if strings.Count(out, "\n\n"+want+"\n") != 1 || strings.Contains(out, "\n\n\n") && where == "the pqc view" {
				t.Errorf("%d findings: %s does not have %q once after an empty line:\n%s", n, where, want, out)
			}
		}
		for where, out := range textAndPQC(t, results, true) {
			if !strings.Contains(out, colorCyan+want+colorReset) && !strings.Contains(out, colorCyan+"\n"+want+colorReset) {
				t.Errorf("%d findings: %s in color does not have %q in the color of the narrative count:\n%q", n, where, want, out)
			}
		}

		results.Summary.NarrativeSuppressed = 3
		for where, out := range textAndPQC(t, results, false) {
			narrative := strings.Index(out, "3 finding(s) withheld as documentation, log or comment text.")
			if documentation := strings.Index(out, strings.TrimSpace(want)); narrative < 0 || documentation < narrative {
				t.Errorf("%d findings: %s does not have both counts, the narrative one first:\n%s", n, where, out)
			}
		}
	}
	for where, out := range textAndPQC(t, pqcTestResults(), false) {
		if strings.Contains(out, "withheld") {
			t.Errorf("%s speaks of withheld findings when there are none:\n%s", where, out)
		}
	}
}

// "No cryptographic findings detected", with a check mark, stood under the
// report on a scan whose every finding was withheld for its path.
func TestTextReportWithheldIsNotNone(t *testing.T) {
	const none = "No cryptographic findings detected"
	removed := &scanner.ConfigReport{Path: "/repo/.cryptoscan.yaml"}
	removed.FindingsRemoved.Total = 3
	for want, results := range map[string]scanner.Results{
		none: {},
		"  ! No findings reported: 1 finding was withheld as documentation\n":   {Summary: scanner.Summary{DocumentationSuppressed: 1}},
		"  ! No findings reported: 2 findings were withheld as documentation\n": {Summary: scanner.Summary{DocumentationSuppressed: 2}},
		"  ! No findings reported: the config file removed 3 findings, and 2 findings were withheld as documentation\n": {
			Summary: scanner.Summary{DocumentationSuppressed: 2}, Config: removed},
		"  " + NothingScanned("/repo") + "\n": {Summary: scanner.Summary{DocumentationSuppressed: 2}, FilesScanned: -1},
	} {
		results.ScanTarget = "/repo"
		results.FilesScanned++
		out, err := NewTextReporter(false).Generate(&results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if !strings.Contains(out, want) || strings.Contains(out, none) != (want == none) {
			t.Errorf("the report does not have %q in place of %q:\n%s", want, none, out)
		}
	}
}

// A directory that a default rule leaves out, and that could not be listed,
// had no word in the report. It is named, whether or not the count of files in
// the others is shown.
func TestTextReportsNameUncountedDirectories(t *testing.T) {
	var twelve []string
	for i := 1; i <= 12; i++ {
		twelve = append(twelve, fmt.Sprintf("a%02d/vendor", i))
	}
	for name, tt := range map[string]struct {
		dirs []string
		want string
	}{
		"one": {[]string{"vendor"},
			"1 directory left out by default could not be read, so its files could not be counted: vendor"},
		"two": {[]string{"node_modules/a", "vendor"},
			"2 directories left out by default could not be read, so their files could not be counted: node_modules/a, vendor"},
		"ten": {twelve[:10],
			"10 directories left out by default could not be read, so their files could not be counted: " + strings.Join(twelve[:10], ", ")},
		"eleven": {twelve[:11],
			"11 directories left out by default could not be read, so their files could not be counted: " + strings.Join(twelve[:10], ", ") + " and 1 more"},
		"twelve": {twelve,
			"12 directories left out by default could not be read, so their files could not be counted: " + strings.Join(twelve[:10], ", ") + " and 2 more"},
	} {
		for _, files := range []int{0, 3} {
			results := pqcTestResults()
			results.Skipped = threeSkipped
			results.Skipped.Files = files
			results.Skipped.Uncounted = tt.dirs
			checkPQCViewLists(t, results, "  "+tt.want+"\n")
			for where, out := range textAndPQC(t, results, true) {
				if !strings.Contains(out, colorYellow+"  "+tt.want+"\n"+colorReset) {
					t.Errorf("%s: %s in color lacks %q:\n%q", name, where, tt.want, out)
				}
				if got := strings.Contains(out, IncludeSkippedHint); got != (files > 0) {
					t.Errorf("%s, %d files counted: %s names --include-skipped: %v", name, files, where, got)
				}
			}
		}
	}
	results := pqcTestResults()
	results.Skipped = threeSkipped
	for where, out := range textAndPQC(t, results, false) {
		if strings.Contains(out, "could not be counted") {
			t.Errorf("%s speaks of directories that could not be counted when there are none:\n%s", where, out)
		}
	}
}

// configurationNotes returns the text of each note in toolConfigurationNotifications
// of the SARIF report on results, and the properties beside them.
func configurationNotes(t *testing.T, results *scanner.Results) ([]string, map[string]json.RawMessage) {
	t.Helper()
	out, err := NewSARIFReporter().Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	var doc sarifInvocations
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Invocations) > 1 {
		t.Fatalf("want one run with at most one invocation, got %+v", doc.Runs)
	}
	if len(doc.Runs[0].Invocations) == 0 {
		return nil, nil
	}
	inv := doc.Runs[0].Invocations[0]
	if !inv.ExecutionSuccessful {
		t.Error("executionSuccessful is false")
	}
	var notes []string
	for _, n := range inv.ToolConfigurationNotifications {
		if n.Level != "note" {
			t.Errorf("the notification %q is of level %s, want note", n.Message.Text, n.Level)
		}
		notes = append(notes, n.Message.Text)
	}
	return notes, inv.Properties
}

// SARIF gives the counts as notes on how the run was configured, for a person,
// and as properties, for a program.
func TestSARIFReportCountsTheFilesOfEachKind(t *testing.T) {
	const (
		directories = "3 files in 3 directories were not scanned (default rules: examples, fixtures, testdata). Scan them with --include-skipped."
		uncounted   = "1 directory left out by default could not be read, so its files could not be counted: vendor"
	)
	withUncounted := threeSkipped
	withUncounted.Uncounted = []string{"vendor"}
	onlyUncounted := scanner.SkippedDirectories{Directories: 1, Rules: []string{"vendor"}, Paths: []string{"vendor"}, Uncounted: []string{"vendor"}}
	for name, tt := range map[string]struct {
		skipped scanner.SkippedDirectories
		kinds   []scanner.SkippedKind
		notes   []string
	}{
		"nothing left out":        {scanner.SkippedDirectories{Rules: []string{}, Paths: []string{}}, []scanner.SkippedKind{}, nil},
		"kinds":                   {scanner.SkippedDirectories{}, threeKinds, []string{threeKindsLine + " " + scanDocsLine}},
		"a kind without the flag": {scanner.SkippedDirectories{}, oneLockFile, []string{oneLockFileLine}},
		"directories":             {threeSkipped, nil, []string{directories}},
		"directories and kinds":   {threeSkipped, threeKinds, []string{directories, threeKindsLine + " " + scanDocsLine}},
		"a directory not counted": {onlyUncounted, nil, []string{uncounted}},
		"all of them":             {withUncounted, oneLockFile, []string{directories, uncounted, oneLockFileLine}},
	} {
		results := createTestResults()
		results.Skipped, results.SkippedKinds = tt.skipped, tt.kinds
		notes, properties := configurationNotes(t, results)
		if !reflect.DeepEqual(notes, tt.notes) {
			t.Errorf("%s: notes = %q, want %q", name, notes, tt.notes)
		}

		var kinds []scanner.SkippedKind
		data, ok := properties["skippedKinds"]
		if ok {
			if err := json.Unmarshal(data, &kinds); err != nil {
				t.Fatalf("%s: properties.skippedKinds: %v", name, err)
			}
		}
		if ok != (len(tt.kinds) > 0) || ok && !reflect.DeepEqual(kinds, tt.kinds) {
			t.Errorf("%s: properties.skippedKinds = %s, want %+v", name, data, tt.kinds)
		}
		var skipped scanner.SkippedDirectories
		data, ok = properties["skipped"]
		if ok {
			if err := json.Unmarshal(data, &skipped); err != nil {
				t.Fatalf("%s: properties.skipped: %v", name, err)
			}
		}
		if ok != (tt.skipped.Directories > 0) || ok && !reflect.DeepEqual(skipped, tt.skipped) {
			t.Errorf("%s: properties.skipped = %s, want %+v", name, data, tt.skipped)
		}
	}
}

// The notes stand beside those on a config file and on files that could not be
// analyzed, and take nothing from them.
func TestSARIFNotesOnKindsKeepTheOthers(t *testing.T) {
	results := resultsWithUnanalyzedFiles()
	results.Config = &scanner.ConfigReport{Path: "/repo/.cryptoscan.yaml", Source: scanner.ConfigSourceFlag}
	results.SkippedKinds = oneLockFile
	notes, properties := configurationNotes(t, results)
	if len(notes) != 2 || !strings.Contains(notes[0], "/repo/.cryptoscan.yaml") || notes[1] != oneLockFileLine {
		t.Errorf("notes = %q, want one on the config file and then %q", notes, oneLockFileLine)
	}
	if properties["configFile"] == nil || properties["skippedKinds"] == nil {
		t.Errorf("properties = %v, want configFile and skippedKinds", properties)
	}
	out, err := NewSARIFReporter().Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "could not be analyzed, so findings for it may be incomplete"); n != 2 {
		t.Errorf("%d notes on files that could not be analyzed, want 2", n)
	}
}

func TestJSONReportCountsTheFilesOfEachKind(t *testing.T) {
	results := createTestResults()
	results.SkippedKinds = threeKinds
	results.Summary.DocumentationSuppressed = 5
	output, err := NewJSONReporter(false).Generate(results)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	for _, want := range []string{
		`"skippedKinds":[{"kind":"documentation or text","files":41},{"kind":"binary file","files":12},{"kind":"lock file","files":4}]`,
		`"documentationSuppressedCount":5`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("the JSON report lacks %s:\n%s", want, output)
		}
	}
}

// What the config file's ignore.files kept out explains a scan without files
// where no report is on the screen.
func TestConfigKeptOut(t *testing.T) {
	config := func(files, directories int) *scanner.ConfigReport {
		return &scanner.ConfigReport{
			Path:         "/repo/.cryptoscan.yaml",
			PathsSkipped: scanner.ConfigPathsSkipped{Files: files, Directories: directories},
		}
	}
	for kept, c := range map[string]*scanner.ConfigReport{
		"3 files":                  config(3, 0),
		"1 directory":              config(0, 1),
		"1 file and 2 directories": config(1, 2),
	} {
		want := "ignore.files in /repo/.cryptoscan.yaml kept " + kept + " out of the scan."
		if got := ConfigKeptOut(c); got != want {
			t.Errorf("ConfigKeptOut = %q, want %q", got, want)
		}
	}
	for _, c := range []*scanner.ConfigReport{nil, config(0, 0)} {
		if got := ConfigKeptOut(c); got != "" {
			t.Errorf("ConfigKeptOut(%+v) = %q, want nothing", c, got)
		}
	}
}
