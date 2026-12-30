// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/csnp/cryptoscan/pkg/reporter"
	"github.com/csnp/cryptoscan/pkg/scanner"
)

// includeUsage is the --include help of every command that has the flag. They
// share its variable and the code that reads it, so its rules are the same.
const includeUsage = "File patterns to include (comma-separated), by the rules of --exclude: a file name (*.go), a directory with everything in it (src/*), or a path from the scan root (cmd/**/*.go). The one difference: a pattern with a wildcard and no directory in it (*.js, **/*.js) matches file names only"

// includeDocsUsage is the --include-docs help of every command that scans, so
// that the flag reads the same wherever a report suggests it.
const includeDocsUsage = "Scan the documentation and text files left out by default, such as README.md and the files in docs, and report the findings withheld because the file or folder is named as documentation, such as api-docs"

// writeNothingScannedNotice says that the scan read no file, for the same
// formats as writeUnanalyzedNotice, since a report without findings reads as a
// clean one. It comes before the notices that say what was left out.
func writeNothingScannedNotice(w io.Writer, format string, results *scanner.Results) {
	if format == "text" || results.FilesScanned > 0 {
		return
	}
	fmt.Fprintf(w, "cryptoscan: %s\n", reporter.NothingScanned(results.ScanTarget))
}

// writeLeftOutByNameNotice says how many files were left out because of their
// kind, and how many findings are withheld because of the path of their file,
// for the same formats as writeUnanalyzedNotice. When no file was scanned, it
// also says what the config file's ignore.files kept out.
func writeLeftOutByNameNotice(w io.Writer, format string, results *scanner.Results) {
	if format == "text" {
		return
	}
	say := func(summary, hint string) {
		if summary != "" {
			fmt.Fprintf(w, "cryptoscan: %s\n", strings.TrimSpace(summary+" "+hint))
		}
	}
	say(reporter.SkippedKindsSummary(results.SkippedKinds), reporter.SkippedKindsHint(results.SkippedKinds))
	if results.FilesScanned == 0 {
		say(reporter.ConfigKeptOut(results.Config), "")
	}
	if n := results.Summary.DocumentationSuppressed; n > 0 {
		say(reporter.DocumentationSummary(n), reporter.ShowDocsHint)
	}
}

// countWithheldDocumentation returns how many of the findings withheld because
// of the path of their file the baseline does not accept. They are set against
// the entries that reported, the findings before the baseline was applied,
// leave over. That is a pass of its own, so that it changes nothing in the one
// that decides the exit code.
func countWithheldDocumentation(reported []scanner.Finding, results *scanner.Results, b *baseline) int {
	if len(results.DocumentationWithheld) == 0 {
		return 0
	}
	withheld := make([]scanner.Finding, len(results.DocumentationWithheld))
	for i, f := range results.DocumentationWithheld {
		// matchedLine returns Match for a finding without source lines.
		withheld[i] = scanner.Finding{File: f.File, PatternID: f.PatternID, Match: f.Source}
	}
	_, accepted := applyBaseline(reported, withheld, results.Metadata[scanner.MetadataScanRoot], b)
	n := 0
	for _, ok := range accepted {
		if !ok {
			n++
		}
	}
	return n
}
