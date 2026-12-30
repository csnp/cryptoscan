// Copyright 2025-2026 CyberSecurity NonProfit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"fmt"
	"strings"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// configSourceText describes where a config file was found, in the words the
// text and SARIF reports use.
func configSourceText(source string) string {
	switch source {
	case scanner.ConfigSourceFlag:
		return "passed with --config"
	case scanner.ConfigSourceScanTarget:
		return "found in the scan target"
	case scanner.ConfigSourceParentDirectory:
		return "found in a directory above the scan target, not in the target itself"
	case scanner.ConfigSourceWorkingDirectory:
		return "found from the working directory, not in the scanned repository"
	default:
		return "source unknown"
	}
}

// configEffects lists, one entry per setting, what a config file removed or
// skipped, with the severities of what each setting removed. Settings that
// removed nothing are left out; an empty list means the file changed nothing
// in this scan.
func configEffects(c *scanner.ConfigReport) []string {
	var effects []string
	removed := []struct {
		setting    string
		count      int
		bySeverity scanner.ConfigSeverityCounts
	}{
		{"ignore.patterns", c.FindingsRemoved.IgnorePatterns, c.FindingsRemoved.IgnorePatternsBySeverity},
		{"ignore.categories", c.FindingsRemoved.IgnoreCategories, c.FindingsRemoved.IgnoreCategoriesBySeverity},
		{"minSeverity", c.FindingsRemoved.MinSeverity, c.FindingsRemoved.MinSeverityBySeverity},
		{"baseline", c.FindingsRemoved.Baseline, c.FindingsRemoved.BaselineBySeverity},
	}
	for _, r := range removed {
		if r.count > 0 {
			effect := fmt.Sprintf("%s removed %s", r.setting, countOf(r.count, "finding", "findings"))
			if breakdown := severityBreakdown(r.bySeverity); breakdown != "" {
				effect += " (" + breakdown + ")"
			}
			effects = append(effects, effect)
		}
	}

	if skipped := skippedPathsText(c); skipped != "" {
		effects = append(effects, fmt.Sprintf("ignore.files kept %s out of the scan", skipped))
	}
	return effects
}

// severityBreakdown words counts as "2 high, 1 low": each severity with a
// count, highest first, in the names --fail-on takes. It is empty when
// nothing is counted.
func severityBreakdown(counts scanner.ConfigSeverityCounts) string {
	var parts []string
	for _, s := range []scanner.Severity{scanner.SeverityCritical, scanner.SeverityHigh, scanner.SeverityMedium, scanner.SeverityLow, scanner.SeverityInfo} {
		if n := counts.Of(s); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(s.String())))
		}
	}
	return strings.Join(parts, ", ")
}

// failOnNotApplied says that a gate run did not take the failOn of a config
// file it found because the value would have raised the threshold, or is
// empty when that did not happen.
func failOnNotApplied(c *scanner.ConfigReport) string {
	f := c.FailOn
	if f == nil || f.Cap == "" {
		return ""
	}
	return fmt.Sprintf("failOn: %s in the file was not applied: a config file found without --config cannot raise the threshold above %s. Pass --config %s to apply it.",
		f.Value, f.Cap, c.Path)
}

// rerunWithoutConfig is the command that repeats the scan without its config
// file. A gate run, and a scan with --fail-on, keep their command and their
// threshold, so that the command's exit code follows the same threshold as
// the run's.
func rerunWithoutConfig(c *scanner.ConfigReport, target string) string {
	command := c.Rerun.Command
	if command == "" {
		command = "scan"
	}
	line := "cryptoscan " + command + " " + target
	if c.Rerun.FailOn != "" {
		line += " --fail-on " + c.Rerun.FailOn
	}
	return line + " --no-config"
}

// noFindingsHeadline replaces "No cryptographic findings detected" when the
// report is empty and a file could not be analyzed, the config file removed or
// skipped something, or a match was left out by an option, by default or for its
// context, since the scan did not establish that nothing was there. The summary
// above it has a line for each kind of withheld finding, so one number here
// covers both.
func noFindingsHeadline(results *scanner.Results) string {
	var reasons []string
	if len(results.UnanalyzedFiles) > 0 {
		reasons = append(reasons, UnanalyzedCount(results.UnanalyzedFiles))
	}
	found := "what was found"
	if c := results.Config; c.Any() {
		var parts []string
		if n := c.FindingsRemoved.Total; n > 0 {
			parts = append(parts, "removed "+countOf(n, "finding", "findings"))
			found = "what else was found"
		}
		if skipped := skippedPathsText(c); skipped != "" {
			parts = append(parts, "kept "+skipped+" out of the scan")
		}
		reasons = append(reasons, "the config file "+strings.Join(parts, " and "))
	}
	// The config file has already said what its own baseline removed.
	if n := results.BaselineAccepted; n > 0 && (results.Config == nil || results.Config.FindingsRemoved.Baseline == 0) {
		reasons = append(reasons, countOf(n, "finding is", "findings are")+" in the baseline")
		found = "what else was found"
	}
	if n := results.Summary.DocumentationSuppressed + results.Summary.NarrativeSuppressed; n > 0 {
		as := " withheld as documentation"
		if results.Summary.NarrativeSuppressed > 0 {
			as += ", log or comment text"
		}
		reasons = append(reasons, countOf(n, "finding was", "findings were")+as)
		found = "what else was found"
	}
	if results.LeftOut.Ignored {
		reasons = append(reasons, found+" is left out by --ignore or --ignore-category")
		found = "what else was found"
	}
	if results.LeftOut.BelowMinSeverity {
		reasons = append(reasons, found+" is below --min-severity")
	}
	// Most projects import a library, so what is left out by default is named
	// only when nothing else explains the empty report.
	if len(reasons) == 0 {
		return "No findings reported: " + leftOutByDefault(results)
	}
	return "No findings reported: " + strings.Join(reasons, ", and ")
}

// leftOutByDefault says which findings the scan leaves out unless it is asked
// for them, and gives the command that shows them. No option for them shows one
// that is below the minimum severity.
func leftOutByDefault(results *scanner.Results) string {
	if !results.LeftOut.Imports && !results.LeftOut.QuantumSafe {
		return "what was found is below the minimum severity"
	}
	what, command := "", "cryptoscan scan "+results.ScanTarget
	if results.LeftOut.Imports {
		what = "library imports"
		command += " --include-imports"
	}
	if results.LeftOut.QuantumSafe {
		if what != "" {
			what += ", SHA-2 and AES findings"
		} else {
			what = "SHA-2 and AES findings"
		}
		command += " --include-quantum-safe"
	}
	return what + " are left out by default\n    Show them with: " + command
}

func skippedPathsText(c *scanner.ConfigReport) string {
	var skipped []string
	if n := c.PathsSkipped.Files; n > 0 {
		skipped = append(skipped, countOf(n, "file", "files"))
	}
	if n := c.PathsSkipped.Directories; n > 0 {
		skipped = append(skipped, countOf(n, "directory", "directories"))
	}
	return strings.Join(skipped, " and ")
}

func countOf(n int, singular, pluralForm string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, pluralForm)
}
