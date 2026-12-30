// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"fmt"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// A long list of folders stops where the list of skipped files does, and the
// number covers all of them. JSON and SARIF carry the whole list.
func TestDocumentationFoldersInEachReport(t *testing.T) {
	results := createTestResults()
	results.SkippedKinds = []scanner.SkippedKind{{Kind: "documentation or text", Files: 30}}
	for i := 10; i < 22; i++ {
		results.SkippedDocumentationDirs = append(results.SkippedDocumentationDirs,
			scanner.DocumentationDirectory{Path: fmt.Sprintf("p%d/docs", i), Files: 2})
	}
	summary, hint := LeftOutByKind(results)
	for _, want := range []string{" Of the documentation or text files, 24 are in documentation folders: p10/docs (2), ", "p19/docs (2) and 2 more."} {
		if !strings.Contains(summary, want) {
			t.Errorf("the summary lacks %q: %s", want, summary)
		}
	}
	if hint != IncludeDocsHint || strings.Contains(summary, "p20/docs") {
		t.Errorf("hint %q, summary %s", hint, summary)
	}

	json, err := NewJSONReporter(false).Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"skippedDocumentationDirs":[{"path":"p10/docs","files":2},`; !strings.Contains(json, want) || !strings.Contains(json, "p21/docs") {
		t.Errorf("the JSON report lacks %s or the last folder", want)
	}
	notes, properties := configurationNotes(t, results)
	if data := string(properties["skippedDocumentationDirs"]); !strings.Contains(data, "p21/docs") {
		t.Errorf("properties.skippedDocumentationDirs = %s", data)
	}
	if all := strings.Join(notes, "\n"); !strings.Contains(all, summary+" "+hint) {
		t.Errorf("no SARIF note says %q:\n%s", summary, all)
	}
}

func TestDocumentationDirsSummary(t *testing.T) {
	folders := func(n, files int) []scanner.DocumentationDirectory {
		var dirs []scanner.DocumentationDirectory
		for i := 0; i < n; i++ {
			dirs = append(dirs, scanner.DocumentationDirectory{Path: fmt.Sprintf("p%02d/docs", i), Files: files})
		}
		return dirs
	}
	const ten = "p00/docs (1), p01/docs (1), p02/docs (1), p03/docs (1), p04/docs (1), p05/docs (1), p06/docs (1), p07/docs (1), p08/docs (1), p09/docs (1)"
	for _, tt := range []struct {
		dirs []scanner.DocumentationDirectory
		all  int
		want string
	}{
		{nil, 3, ""},
		{folders(1, 1), 1, "It is in a documentation folder: p00/docs."},
		{folders(1, 1), 3, "Of the documentation or text files, 1 is in a documentation folder: p00/docs (1)."},
		{folders(1, 2), 3, "Of the documentation or text files, 2 are in a documentation folder: p00/docs (2)."},
		{folders(2, 1), 3, "Of the documentation or text files, 2 are in documentation folders: p00/docs (1), p01/docs (1)."},
		{folders(10, 1), 12, "Of the documentation or text files, 10 are in documentation folders: " + ten + "."},
		{folders(11, 1), 12, "Of the documentation or text files, 11 are in documentation folders: " + ten + " and 1 more."},
	} {
		kinds := []scanner.SkippedKind{{Kind: "documentation or text", Files: tt.all}}
		if got := DocumentationDirsSummary(tt.dirs, kinds); got != tt.want {
			t.Errorf("%d folders, %d files:\n got %q\nwant %q", len(tt.dirs), tt.all, got, tt.want)
		}
	}
}

// Only stderr said that findings were withheld, so a SARIF file kept from a
// run read as one with no such findings.
func TestSARIFReportNotesWithheldFindings(t *testing.T) {
	results := createTestResults()
	results.Summary.DocumentationSuppressed = 2
	notes, properties := configurationNotes(t, results)
	want := "2 findings withheld because the file or folder is named as documentation, such as api-docs. Show them with --include-docs."
	if len(notes) != 1 || notes[0] != want {
		t.Errorf("the notes are %q, want %q alone", notes, want)
	}
	if properties != nil {
		t.Errorf("properties = %v, want none for a note alone", properties)
	}
	results.Summary.DocumentationSuppressed = 0
	if notes, _ := configurationNotes(t, results); len(notes) != 0 {
		t.Errorf("the notes are %q when nothing was withheld", notes)
	}
}
