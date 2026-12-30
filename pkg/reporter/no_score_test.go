// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/analyzer"
	"github.com/csnp/cryptoscan/pkg/scanner"
)

// A report whose only findings are trust findings has nothing to score. It
// gives no score, says why, and does not point at counts in the box.
func TestTextShowsNoScoreForTrustAlone(t *testing.T) {
	results := createTestResults()
	results.Findings = []scanner.Finding{{ID: "TRUST-1", Category: "Trust", Quantum: scanner.QuantumUnknown}}
	results.Summary = scanner.Summary{TotalFindings: 1, ByQuantumRisk: map[string]int{"UNKNOWN": 1}}
	results.MigrationScore = analyzer.CalculateMigrationScore(results.Findings)

	out, err := NewTextReporter(false).Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(strings.ReplaceAll(out, "│", " ")), " ")
	want := "No findings to score, so there is no score. 1 Trust finding is not counted: trust findings are not quantum findings."
	if !strings.Contains(text, want) {
		t.Errorf("the report does not say %q:\n%s", want, out)
	}
	for _, not := range []string{"Score:", "box above"} {
		if strings.Contains(out, not) {
			t.Errorf("the report says %q:\n%s", not, out)
		}
	}
}

// An empty report gives each reason once, and one number for all the findings
// it withheld. It has a check mark only when nothing was left out that can be
// new. What is left out by default is named when there is no other reason.
func TestEmptyReportGivesEachReasonOnce(t *testing.T) {
	withBaseline := &scanner.ConfigReport{Path: "/repo/.cryptoscan.yaml"}
	withBaseline.FindingsRemoved.Baseline, withBaseline.FindingsRemoved.Total = 3, 3
	withPatterns := &scanner.ConfigReport{Path: "/repo/.cryptoscan.yaml"}
	withPatterns.FindingsRemoved.IgnorePatterns, withPatterns.FindingsRemoved.Total = 2, 2
	docs := scanner.Summary{DocumentationSuppressed: 1}
	for want, results := range map[string]scanner.Results{
		"  ✓ No new findings: 3 findings are in the baseline\n":                                    {BaselineAccepted: 3},
		"  ! No findings reported: what was found is below --min-severity\n":                       {LeftOut: scanner.LeftOut{BelowMinSeverity: true}},
		"  ! No findings reported: 1 finding was withheld as documentation, log or comment text\n": {Summary: scanner.Summary{NarrativeSuppressed: 1}},
		"  ! No findings reported: 3 findings were withheld as documentation, log or comment text\n": {
			Summary: scanner.Summary{DocumentationSuppressed: 1, NarrativeSuppressed: 2}},
		"  ! No findings reported: 3 findings are in the baseline, and 1 finding was withheld as documentation\n": {
			BaselineAccepted: 3, Summary: docs},
		"  ! No findings reported: 1 finding was withheld as documentation, and what else was found is below --min-severity\n": {
			Summary: docs, LeftOut: scanner.LeftOut{BelowMinSeverity: true}},
		"  ! No findings reported: the config file removed 3 findings\n": {BaselineAccepted: 3, Config: withBaseline},
		"  ! No findings reported: the config file removed 2 findings, and what else was found is below --min-severity\n": {
			LeftOut: scanner.LeftOut{BelowMinSeverity: true}, Config: withPatterns},
		"  ! No findings reported: 3 findings are in the baseline, and what else was found is below --min-severity\n": {
			BaselineAccepted: 3, LeftOut: scanner.LeftOut{BelowMinSeverity: true}},
		"  ! No findings reported: 3 findings are in the baseline, and 1 finding was withheld as documentation, log or comment text\n": {
			BaselineAccepted: 3, Summary: scanner.Summary{NarrativeSuppressed: 1}},
		"  ! No findings reported: what was found is left out by --ignore or --ignore-category\n": {
			LeftOut: scanner.LeftOut{Ignored: true, Imports: true, QuantumSafe: true}},
		"  ! No findings reported: what was found is left out by --ignore or --ignore-category, and what else was found is below --min-severity\n": {
			LeftOut: scanner.LeftOut{Ignored: true, BelowMinSeverity: true}},
		"  ! No findings reported: library imports, SHA-2 and AES findings are left out by default\n    Show them with: cryptoscan scan /repo --include-imports --include-quantum-safe\n": {
			LeftOut: scanner.LeftOut{Imports: true, QuantumSafe: true}},
		"  ! No findings reported: what was found is below the minimum severity\n": {LeftOut: scanner.LeftOut{DefaultBelowMin: true}},
		"  ✓ No new findings: 2 findings are in the baseline\n":                    {BaselineAccepted: 2, LeftOut: scanner.LeftOut{DefaultBelowMin: true}},
		"  ✓ No new findings: 1 finding is in the baseline\n":                      {BaselineAccepted: 1, LeftOut: scanner.LeftOut{Imports: true, QuantumSafe: true}},
	} {
		results.ScanTarget, results.FilesScanned = "/repo", 1
		out, err := NewTextReporter(false).Generate(&results)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if !strings.Contains(out, want) || strings.Contains(out, "No cryptographic findings detected") ||
			strings.Contains(out, "✓") != strings.Contains(want, "✓") {
			t.Errorf("the report does not have %q:\n%s", want, out)
		}
	}
}
