// Copyright 2025-2026 CyberSecurity NonProfit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

func resultsWithUnanalyzedFiles() *scanner.Results {
	results := createTestResults()
	results.UnanalyzedFiles = []scanner.UnanalyzedFile{
		{File: "/test/path/bad.go", Line: 7, Reason: "internal error: slice bounds out of range"},
		{File: "/test/path/early.go", Reason: "internal error: before line analysis"},
	}
	return results
}

func TestTextReportListsUnanalyzedFiles(t *testing.T) {
	output, err := NewTextReporter(false).Generate(resultsWithUnanalyzedFiles())
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	for _, want := range []string{
		"2 files could not be analyzed, so this report may be incomplete:",
		"/test/path/bad.go:7  internal error: slice bounds out of range",
		"/test/path/early.go  internal error: before line analysis",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("text report is missing %q", want)
		}
	}

	clean, err := NewTextReporter(false).Generate(createTestResults())
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if strings.Contains(clean, "could not be analyzed") {
		t.Error("text report mentions unanalyzed files when there are none")
	}
}

// The request to report the file is for an internal error, which is a scanner
// defect. An entry for a package.json that could not be decoded points at the
// part of the file to check, and does not add the request.
func TestTextReportAsksToReportInternalError(t *testing.T) {
	const request = "Report this at https://github.com/csnp/cryptoscan/issues with the line shown."
	manifest := scanner.UnanalyzedFile{
		File:   "/test/path/package.json",
		Line:   4,
		Reason: "not valid JSON: invalid character '}' looking for beginning of object key string",
	}
	internal := scanner.UnanalyzedFile{
		File:   "/test/path/bad.go",
		Line:   7,
		Reason: "internal error: slice bounds out of range",
	}

	tests := []struct {
		name        string
		files       []scanner.UnanalyzedFile
		wantRequest bool
	}{
		{"manifest only", []scanner.UnanalyzedFile{manifest}, false},
		{"internal error only", []scanner.UnanalyzedFile{internal}, true},
		{"both", []scanner.UnanalyzedFile{internal, manifest}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := createTestResults()
			results.UnanalyzedFiles = tt.files
			output, err := NewTextReporter(false).Generate(results)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			for _, u := range tt.files {
				if want := fmt.Sprintf("%s:%d  %s", u.File, u.Line, u.Reason); !strings.Contains(output, want) {
					t.Errorf("text report is missing %q", want)
				}
			}
			if got := strings.Contains(output, request); got != tt.wantRequest {
				t.Errorf("report request shown = %v, want %v", got, tt.wantRequest)
			}
		})
	}
}

// Each kind of reason has its own next step, on the line after the files. A
// target that is one file is listed here, and not with the skipped files, when
// it was not searched because of what it holds or because of its name; a
// skipped file has the same next step. Such a target can be accepted by its
// name, which /dev/stdin does not have.
func TestTextReportGivesNextStepForUnread(t *testing.T) {
	const (
		report   = "  Report this at https://github.com/csnp/cryptoscan/issues with the line shown.\n"
		unread   = "  Fix the cause shown and scan again, or leave them out: pass each path, as seen from the scanned directory (for a single file, its name), to --exclude.\n"
		built    = "  Scan the source these files were built from, or search them for algorithm names.\n"
		docs     = "  Scan documentation with --include-docs.\n"
		kind     = "  To scan this file all the same, pass it on standard input (on Linux and macOS: cryptoscan scan /dev/stdin < FILE).\n"
		manifest = "  Check the dependency manifests for cryptography libraries by hand.\n"
		accept   = "  To accept that a file is not scanned, pass its name to --exclude.\n"
	)
	for reason, tt := range map[string]struct {
		step   string
		target bool
	}{
		"internal error: slice bounds out of range":                     {report, false},
		"could not be read: permission denied":                          {unread, false},
		"minified or generated: its lines average 674 bytes":            {built, true},
		"minified or generated: a line is 1 MB or longer":               {built, true},
		"minified: the file name ends in .min.js":                       {built, true},
		"starts like a compiled program: the scanner reads source text": {built, true},
		"files of this kind are not scanned: binary file":               {built, true},
		"files of this kind are not scanned: source map":                {built, true},
		"files of this kind are not scanned: documentation or text":     {docs, true},
		"files of this kind are not scanned: lock file":                 {kind, true},
		"dependency manifest: the scanner does not read this format":    {manifest, true},
		"not valid JSON: unexpected end of JSON input":                  {"", false},
	} {
		for _, path := range []string{"/test/path/app", "/dev/stdin", "/dev/fd/3", "/proc/self/fd/11"} {
			want := tt.step
			if tt.target && path == "/test/path/app" {
				want += accept
			}
			results := createTestResults()
			results.UnanalyzedFiles = []scanner.UnanalyzedFile{{File: path, Reason: reason}}
			output, err := NewTextReporter(false).Generate(results)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			if line := "    " + path + "  " + reason + "\n" + want; !strings.Contains(output, line) {
				t.Errorf("text report is missing %q", line)
			}
			for _, step := range []string{report, unread, built, docs, kind, manifest, accept} {
				if got := strings.Contains(output, step); got != strings.Contains(want, step) {
					t.Errorf("%s  %s: %q shown = %v", path, reason, step, got)
				}
			}
		}
	}
}

// A tree can hold many files this user may not read. The text report names ten
// of them, and gives the next step for a file it does not name as well.
func TestTextReportNamesTenFilesNotAnalyzed(t *testing.T) {
	results := createTestResults()
	for i := 1; i <= 12; i++ {
		reason := "not valid JSON: unexpected end of JSON input"
		if i == 12 {
			reason = "could not be read: permission denied"
		}
		results.UnanalyzedFiles = append(results.UnanalyzedFiles, scanner.UnanalyzedFile{
			File: fmt.Sprintf("/test/path/%02d", i), Reason: reason,
		})
	}
	output, err := NewTextReporter(false).Generate(results)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	want := "    /test/path/10  not valid JSON: unexpected end of JSON input\n" +
		"    and 2 more, listed under unanalyzedFiles in --format json\n" +
		"  Fix the cause shown and scan again, or leave them out: pass each path, as seen from the scanned directory (for a single file, its name), to --exclude.\n"
	if !strings.Contains(output, want) {
		t.Errorf("text report is missing %q:\n%s", want, output)
	}
	if !strings.Contains(output, "  12 files could not be analyzed") || strings.Contains(output, "/test/path/11") {
		t.Errorf("text report does not count 12 files and name 10:\n%s", output)
	}
}

func TestJSONReportListsUnanalyzedFiles(t *testing.T) {
	output, err := NewJSONReporter(false).Generate(resultsWithUnanalyzedFiles())
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	var report struct {
		UnanalyzedFiles []struct {
			File   string `json:"file"`
			Line   int    `json:"line"`
			Reason string `json:"reason"`
		} `json:"unanalyzedFiles"`
	}
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(report.UnanalyzedFiles) != 2 {
		t.Fatalf("expected 2 unanalyzed files, got %+v", report.UnanalyzedFiles)
	}
	first := report.UnanalyzedFiles[0]
	if first.File != "/test/path/bad.go" || first.Line != 7 || !strings.Contains(first.Reason, "slice bounds") {
		t.Errorf("unexpected first entry: %+v", first)
	}
}

type sarifNotificationsReport struct {
	Runs []struct {
		Invocations []struct {
			ExecutionSuccessful        bool `json:"executionSuccessful"`
			ToolExecutionNotifications []struct {
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"toolExecutionNotifications"`
		} `json:"invocations"`
	} `json:"runs"`
}

func TestSARIFReportListsUnanalyzedFiles(t *testing.T) {
	output, err := NewSARIFReporter().Generate(resultsWithUnanalyzedFiles())
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	var report sarifNotificationsReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if len(report.Runs) != 1 || len(report.Runs[0].Invocations) != 1 {
		t.Fatalf("expected one run with one invocation, got %s", output)
	}
	invocation := report.Runs[0].Invocations[0]
	if !invocation.ExecutionSuccessful {
		t.Error("executionSuccessful = false, want true: the run completed")
	}
	notes := invocation.ToolExecutionNotifications
	if len(notes) != 2 {
		t.Fatalf("expected 2 notifications, got %d", len(notes))
	}

	withLine := notes[0]
	if withLine.Level != "error" {
		t.Errorf("level = %q, want error", withLine.Level)
	}
	if !strings.Contains(withLine.Message.Text, "could not be analyzed") ||
		!strings.Contains(withLine.Message.Text, "slice bounds out of range") {
		t.Errorf("message %q does not explain the gap", withLine.Message.Text)
	}
	loc := withLine.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "bad.go" {
		t.Errorf("uri = %q, want bad.go", loc.ArtifactLocation.URI)
	}
	if loc.Region == nil || loc.Region.StartLine != 7 {
		t.Errorf("region = %+v, want startLine 7", loc.Region)
	}

	// SARIF requires startLine >= 1, so a file with no known line carries no
	// region at all.
	if region := notes[1].Locations[0].PhysicalLocation.Region; region != nil {
		t.Errorf("expected no region for a file with no known line, got %+v", region)
	}
}

func TestSARIFOmitsInvocationsWhenAllIsRead(t *testing.T) {
	output, err := NewSARIFReporter().Generate(createTestResults())
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if strings.Contains(output, `"invocations"`) {
		t.Errorf("expected no invocations when every file was analyzed, got %s", output)
	}
	if !strings.Contains(output, `"startLine": 42`) {
		t.Error("finding results lost their region")
	}
}
