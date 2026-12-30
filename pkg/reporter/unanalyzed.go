// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"fmt"
	"slices"
	"strings"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// builtFilesStep is the next step for files that were not searched because
// they look minified, generated or compiled.
const builtFilesStep = "Scan the source these files were built from, or search them for algorithm names."

// manifestsStep is the next step for dependency manifests that the scanner has
// no reader for.
const manifestsStep = "Check the dependency manifests for cryptography libraries by hand."

// UnanalyzedCount says how many files and directories are in files, as in
// "2 files and 1 directory could not be analyzed".
func UnanalyzedCount(files []scanner.UnanalyzedFile) string {
	directories := 0
	for _, u := range files {
		if u.IsDirectory() {
			directories++
		}
	}
	var counts []string
	if n := len(files) - directories; n > 0 {
		counts = append(counts, countOf(n, "file", "files"))
	}
	if directories > 0 {
		counts = append(counts, countOf(directories, "directory", "directories"))
	}
	return strings.Join(counts, " and ") + " could not be analyzed"
}

// UnanalyzedSummary heads the list of what could not be analyzed in the text
// reports, and in the notice the scan command prints where no text report is on
// the screen.
func UnanalyzedSummary(files []scanner.UnanalyzedFile) string {
	return UnanalyzedCount(files) + ", so this report may be incomplete:"
}

// UnanalyzedNextSteps returns the next steps for what could not be analyzed, a
// sentence for each kind of reason among them. They end the list that
// UnanalyzedSummary heads.
func UnanalyzedNextSteps(files []scanner.UnanalyzedFile) []string {
	var steps []string
	// An internal error is a scanner defect, worth reporting. For a manifest
	// that could not be decoded, the line and reason point at the part of the
	// file to check.
	if slices.ContainsFunc(files, scanner.UnanalyzedFile.IsInternalError) {
		steps = append(steps, "Report this at https://github.com/csnp/cryptoscan/issues with the line shown.")
	}
	// Every command that scans takes --exclude.
	if slices.ContainsFunc(files, scanner.UnanalyzedFile.IsUnread) {
		steps = append(steps, "Fix the cause shown and scan again, or leave them out: pass each path, as seen from the scanned directory (for a single file, its name), to --exclude.")
	}
	if slices.ContainsFunc(files, scanner.UnanalyzedFile.IsBuilt) {
		steps = append(steps, builtFilesStep)
	}
	if slices.ContainsFunc(files, scanner.UnanalyzedFile.IsUnreadManifest) {
		steps = append(steps, manifestsStep)
	}
	// Only a target is listed for its name, so there is one such file.
	switch {
	case slices.ContainsFunc(files, scanner.UnanalyzedFile.IsDocumentation):
		steps = append(steps, IncludeDocsHint)
	case slices.ContainsFunc(files, scanner.UnanalyzedFile.IsUnscannedKind):
		steps = append(steps, "To scan this file all the same, pass it on standard input (on Linux and macOS: cryptoscan scan /dev/stdin < FILE).")
	}
	if slices.ContainsFunc(files, scanner.UnanalyzedFile.IsIgnorable) {
		steps = append(steps, "To accept that a file is not scanned, pass its name to --exclude.")
	}
	return steps
}

// leftOut lists what the scan did not read, or not to the end, for the scan
// report and the pqc view. A count of findings says nothing about files that
// were not searched, so a short report must not read as a clean one. Each part
// follows an empty line. It is "" when nothing was left out.
func (r *TextReporter) leftOut(results *scanner.Results) string {
	var b strings.Builder
	if len(results.UnanalyzedFiles) > 0 {
		r.writeUnanalyzedFiles(&b, results.UnanalyzedFiles)
	}
	if len(results.SkippedFiles) > 0 {
		r.writeSkippedFiles(&b, results.SkippedFiles)
	}
	if len(results.SkippedDependencyDirs) > 0 {
		r.writeSkippedDependencyDirs(&b, results.SkippedDependencyDirs)
	}
	if results.Skipped.Files > 0 {
		r.writeLeftOut(&b, SkippedDirectoriesSummary(results.Skipped), IncludeSkippedHint)
	}
	if dirs := results.Skipped.Uncounted; len(dirs) > 0 {
		r.writeLeftOut(&b, UncountedDirectoriesSummary(dirs), "")
	}
	if summary := SkippedKindsSummary(results.SkippedKinds); summary != "" {
		r.writeLeftOut(&b, summary, SkippedKindsHint(results.SkippedKinds))
	}
	return b.String()
}

// writeUnanalyzedFiles names what the scanner could not analyze, and why. A
// tree can hold many files this user may not read, so it stops at the number
// of skipped files the report names.
func (r *TextReporter) writeUnanalyzedFiles(b *strings.Builder, files []scanner.UnanalyzedFile) {
	b.WriteString("\n" + r.color(colorYellow, "  "+UnanalyzedSummary(files)+"\n"))
	for i, u := range files {
		if i == maxSkippedListed {
			fmt.Fprintf(b, "    and %d more, listed under unanalyzedFiles in --format json\n", len(files)-maxSkippedListed)
			break
		}
		location := u.File
		if u.Line > 0 {
			location = fmt.Sprintf("%s:%d", u.File, u.Line)
		}
		fmt.Fprintf(b, "    %s  %s\n", location, u.Reason)
	}
	for _, step := range UnanalyzedNextSteps(files) {
		b.WriteString("  " + step + "\n")
	}
}
