// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"fmt"
	"slices"
	"strings"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// IncludeDocsHint names the flag that scans the documentation
// SkippedKindsSummary counts.
const IncludeDocsHint = "Scan documentation with --include-docs."

// ShowDocsHint names the flag that shows the findings DocumentationSummary
// counts.
const ShowDocsHint = "Show them with --include-docs."

// SkippedKindsSummary says how many files were left out because of their kind,
// and how many there are of each, as in "3 files were not scanned because of
// their kind (binary file: 2, lock file: 1)." It is "" when there are none.
// The text report, the pqc text view, the SARIF report and the notice the
// commands print for the other formats all use it.
func SkippedKindsSummary(kinds []scanner.SkippedKind) string {
	total := 0
	counts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		total += k.Files
		counts = append(counts, fmt.Sprintf("%s: %d", k.Kind, k.Files))
	}
	if total == 0 {
		return ""
	}
	verb, whose := "were", "their"
	if total == 1 {
		verb, whose = "was", "its"
	}
	return fmt.Sprintf("%s %s not scanned because of %s kind (%s).",
		countOf(total, "file", "files"), verb, whose, strings.Join(counts, ", "))
}

// DocumentationDirsSummary names the documentation directories that hold some
// of the files SkippedKindsSummary counts as documentation or text, with the
// number of these in each. An image in such a directory is not one of them. It
// is "" when there are none, and stops at the number of skipped files the text
// report names.
func DocumentationDirsSummary(dirs []scanner.DocumentationDirectory, kinds []scanner.SkippedKind) string {
	if len(dirs) == 0 {
		return ""
	}
	inDirs, all := 0, 0
	for _, d := range dirs {
		inDirs += d.Files
	}
	for _, k := range kinds {
		all += k.Files
	}
	if all == 1 {
		return "It is in a documentation folder: " + dirs[0].Path + "."
	}
	var names []string
	for _, d := range dirs[:min(len(dirs), maxSkippedListed)] {
		names = append(names, fmt.Sprintf("%s (%d)", d.Path, d.Files))
	}
	list := strings.Join(names, ", ")
	if more := len(dirs) - maxSkippedListed; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	verb, where := "are", "documentation folders"
	if inDirs == 1 {
		verb = "is"
	}
	if len(dirs) == 1 {
		where = "a documentation folder"
	}
	return fmt.Sprintf("Of the documentation or text files, %d %s in %s: %s.", inDirs, verb, where, list)
}

// LeftOutByKind is what every report says of the files left out because of
// their kind: how many there are, the documentation folders that hold some of
// them, and the flag that scans documentation. Both are "" when there are none.
func LeftOutByKind(results *scanner.Results) (summary, hint string) {
	summary = SkippedKindsSummary(results.SkippedKinds)
	if dirs := DocumentationDirsSummary(results.SkippedDocumentationDirs, results.SkippedKinds); dirs != "" {
		summary += " " + dirs
	}
	return summary, SkippedKindsHint(results.SkippedKinds)
}

// SkippedKindsHint is IncludeDocsHint when documentation is among kinds, and ""
// when it is not: no flag scans the files of another kind.
func SkippedKindsHint(kinds []scanner.SkippedKind) string {
	if slices.ContainsFunc(kinds, scanner.SkippedKind.IsDocumentation) {
		return IncludeDocsHint
	}
	return ""
}

// DocumentationSummary says how many findings are withheld because of the path
// of their file.
func DocumentationSummary(withheld int) string {
	return countOf(withheld, "finding", "findings") +
		" withheld because the file or folder is named as documentation, such as api-docs."
}

// UncountedDirectoriesSummary names the directories left out by default that
// could not be listed, so that SkippedDirectoriesSummary does not count what
// they hold. It stops at the number of skipped files the text report names.
func UncountedDirectoriesSummary(dirs []string) string {
	whose := "their"
	if len(dirs) == 1 {
		whose = "its"
	}
	names := strings.Join(dirs[:min(len(dirs), maxSkippedListed)], ", ")
	if more := len(dirs) - maxSkippedListed; more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("%s left out by default could not be read, so %s files could not be counted: %s",
		countOf(len(dirs), "directory", "directories"), whose, names)
}

// ConfigKeptOut says what the config file's ignore.files kept out of the scan,
// or is "" when that is nothing. The text report has a block on the config
// file; this is for a run that scanned no file and prints no such report.
func ConfigKeptOut(c *scanner.ConfigReport) string {
	if c == nil {
		return ""
	}
	kept := skippedPathsText(c)
	if kept == "" {
		return ""
	}
	return fmt.Sprintf("ignore.files in %s kept %s out of the scan.", c.Path, kept)
}

// leftOutNotes returns the notes of a SARIF report on what the default rules
// left out, a sentence or two for each: the directories, those of them that
// could not be counted, the files of each kind, and the findings withheld
// because of the path of their file.
func leftOutNotes(results *scanner.Results) []string {
	var notes []string
	if results.Skipped.Files > 0 {
		notes = append(notes, SkippedDirectoriesSummary(results.Skipped)+" "+IncludeSkippedHint)
	}
	if dirs := results.Skipped.Uncounted; len(dirs) > 0 {
		notes = append(notes, UncountedDirectoriesSummary(dirs))
	}
	if summary, hint := LeftOutByKind(results); summary != "" {
		notes = append(notes, strings.TrimSpace(summary+" "+hint))
	}
	if n := results.Summary.DocumentationSuppressed; n > 0 {
		notes = append(notes, DocumentationSummary(n)+" "+ShowDocsHint)
	}
	return notes
}

// writeLeftOut writes one of the sentences on what was left out, after an
// empty line, and under it the one that names a flag, if there is one.
func (r *TextReporter) writeLeftOut(b *strings.Builder, summary, hint string) {
	b.WriteString("\n" + r.color(colorYellow, "  "+summary+"\n"))
	if hint != "" {
		b.WriteString("  " + hint + "\n")
	}
}

// withheldAsDocumentation says how many findings are withheld because of the
// path of their file, and how to show them. It is "" when there are none.
func (r *TextReporter) withheldAsDocumentation(results *scanner.Results) string {
	n := results.Summary.DocumentationSuppressed
	if n == 0 {
		return ""
	}
	return r.color(colorCyan, "  "+DocumentationSummary(n)+"\n  "+ShowDocsHint+"\n")
}
