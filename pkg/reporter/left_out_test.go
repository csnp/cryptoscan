// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// A directory that could not be listed can hold any number of files, so the
// heading counts it as a directory and not as one more file.
func TestTextReportCountsDirectoriesThatCouldNotBeListed(t *testing.T) {
	file := scanner.UnanalyzedFile{File: "/test/path/app.py", Reason: "could not be read: permission denied"}
	directory := scanner.UnanalyzedFile{File: "/test/path/locked", Reason: "directory could not be read: permission denied"}
	other := scanner.UnanalyzedFile{File: "/test/path/vault", Reason: "directory could not be read: input/output error"}

	for heading, files := range map[string][]scanner.UnanalyzedFile{
		"1 file could not be analyzed":                   {file},
		"1 directory could not be analyzed":              {directory},
		"1 file and 2 directories could not be analyzed": {file, directory, other},
	} {
		results := createTestResults()
		results.UnanalyzedFiles = files
		output, err := NewTextReporter(false).Generate(results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		want := "\n  " + heading + ", so this report may be incomplete:\n"
		for _, u := range files {
			want += "    " + u.File + "  " + u.Reason + "\n"
		}
		want += "  Fix the cause shown and scan again, or leave them out: pass each path, as seen from the scanned directory (for a single file, its name), to --exclude.\n"
		if !strings.Contains(output, want) {
			t.Errorf("text report is missing\n%s\nin\n%s", want, output)
		}
	}
}

// A report without findings ended in the green check mark of a clean one, also
// when it listed a file that was not analyzed. The line in its place gives
// every reason there is.
func TestTextReportThatListsAFileNotAnalyzedHasNoCheckMark(t *testing.T) {
	removed := &scanner.ConfigReport{
		Path:            "/repo/.cryptoscan.yaml",
		Source:          scanner.ConfigSourceFlag,
		FindingsRemoved: scanner.ConfigFindingsRemoved{IgnorePatterns: 3, Total: 3},
	}
	for reasons, config := range map[string]*scanner.ConfigReport{
		"1 file could not be analyzed":                                         nil,
		"1 file could not be analyzed, and the config file removed 3 findings": removed,
	} {
		results := emptyResultsWithConfig(config)
		results.UnanalyzedFiles = []scanner.UnanalyzedFile{{File: "/repo/app.py", Reason: "could not be read: permission denied"}}
		output, err := NewTextReporter(true).Generate(results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		want := "\n" + colorYellow + "  ! No findings reported: " + reasons + "\n"
		if !strings.Contains(output, want) || strings.Contains(output, "No cryptographic findings detected") {
			t.Errorf("text report has the wrong line in place of findings, want %q:\n%s", want, output)
		}
	}
}

// Only a minified file has a source to scan in its place. A named pipe has
// none.
func TestTextReportGivesTheMinifiedAdviceOnlyForAMinifiedFile(t *testing.T) {
	const advice = "Scan the source these files were built from"
	pipe := scanner.SkippedFile{File: "/test/path/events", Reason: "named pipe, socket or device"}
	named := scanner.SkippedFile{File: "/test/path/app.min.js", Reason: "minified: the file name ends in .min.js"}
	measured := scanner.SkippedFile{File: "/test/path/app.js", Reason: "minified or generated: its lines average 674 bytes"}
	for _, tt := range []struct {
		files []scanner.SkippedFile
		want  bool
	}{
		{[]scanner.SkippedFile{pipe}, false},
		{[]scanner.SkippedFile{named}, true},
		{[]scanner.SkippedFile{measured, pipe}, true},
	} {
		results := createTestResults()
		results.SkippedFiles = tt.files
		output, err := NewTextReporter(false).Generate(results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if got := strings.Contains(output, advice); got != tt.want {
			t.Errorf("%+v: advice for minified files shown = %v, want %v", tt.files, got, tt.want)
		}
	}
}

// colorCodes matches the codes that color a report.
var colorCodes = regexp.MustCompile("\x1b\\[[0-9;]*m")

// The pqc view named none of the files it had no findings for, and the command
// prints no notice for a text view. It now lists what the scan report lists,
// after one empty line, with and without color.
func TestPQCViewListsWhatTheScanDidNotRead(t *testing.T) {
	leaveOut := []struct {
		line  string
		leave func(*scanner.Results)
	}{
		{"    /src/locked.py  could not be read: permission denied\n", func(r *scanner.Results) {
			r.UnanalyzedFiles = []scanner.UnanalyzedFile{{File: "/src/locked.py", Reason: "could not be read: permission denied"}}
		}},
		{"    /src/app.min.js  minified: the file name ends in .min.js\n", func(r *scanner.Results) {
			r.SkippedFiles = []scanner.SkippedFile{{File: "/src/app.min.js", Reason: "minified: the file name ends in .min.js"}}
		}},
		{"    web/node_modules\n", func(r *scanner.Results) {
			r.SkippedDependencyDirs = []string{"web/node_modules"}
		}},
		{"  3 files in 3 directories were not scanned", func(r *scanner.Results) {
			r.Skipped = threeSkipped
		}},
	}
	all := pqcTestResults()
	var lines []string
	for _, tt := range leaveOut {
		results := pqcTestResults()
		tt.leave(results)
		checkPQCViewLists(t, results, tt.line)

		tt.leave(all)
		lines = append(lines, tt.line)
	}
	checkPQCViewLists(t, all, lines...)

	view, err := NewPQCReporter(false).Generate(pqcTestResults())
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if strings.Contains(view, "\n\n\n") {
		t.Errorf("the pqc view has two empty lines where nothing was left out:\n%s", view)
	}
}

// checkPQCViewLists checks that the pqc view and the scan report hold the same
// list of what was left out, once, with each of lines in it.
func checkPQCViewLists(t *testing.T, results *scanner.Results, lines ...string) {
	t.Helper()
	for _, color := range []bool{false, true} {
		text := NewTextReporter(color)
		report, err := text.Generate(results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		view, err := NewPQCReporter(color).Generate(results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if colored := colorCodes.MatchString(report) && colorCodes.MatchString(view); colored != color {
			t.Errorf("color in the reports = %v, want %v", colored, color)
		}
		left := colorCodes.ReplaceAllString(text.leftOut(results), "")
		report = colorCodes.ReplaceAllString(report, "")
		view = colorCodes.ReplaceAllString(view, "")

		for _, line := range lines {
			if !strings.Contains(left, line) {
				t.Errorf("color %v: the list has no %q:\n%s", color, line, left)
			}
		}
		if n := strings.Count(report, "\n"+left+"\n"); n != 1 {
			t.Errorf("color %v: the scan report has the list %d times, want 1:\n%s\nin\n%s", color, n, left, report)
		}
		if n := strings.Count(view, "\n"+left+"\n  To see each finding"); n != 1 || strings.Contains(view, "\n\n\n") {
			t.Errorf("color %v: the pqc view has the list %d times, want 1 after one empty line:\n%s\nin\n%s", color, n, left, view)
		}
	}
}

// A SARIF consumer is told whether a file or a whole directory is missing.
func TestSARIFReportTellsADirectoryFromAFile(t *testing.T) {
	results := createTestResults()
	results.UnanalyzedFiles = []scanner.UnanalyzedFile{
		{File: "/test/path/app.py", Reason: "could not be read: permission denied"},
		{File: "/test/path/locked", Reason: "directory could not be read: permission denied"},
	}
	output, err := NewSARIFReporter().Generate(results)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	var report sarifNotificationsReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	var got []string
	for _, n := range report.Runs[0].Invocations[0].ToolExecutionNotifications {
		got = append(got, n.Message.Text)
	}
	want := []string{
		"File could not be analyzed, so findings for it may be incomplete: could not be read: permission denied",
		"Directory could not be analyzed, so findings for it may be incomplete: directory could not be read: permission denied",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("notifications = %q, want %q", got, want)
	}
}
