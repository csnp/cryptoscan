// Copyright 2025-2026 CyberSecurity NonProfit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"slices"

	"github.com/spf13/cobra"
)

// defaultGateFailOn is gate's threshold when neither --fail-on nor a config
// file sets one. scan alone fails only on CRITICAL, which lets HIGH findings
// such as RSA-2048 key generation through a build.
const defaultGateFailOn = "high"

// gateFormats are the reports gate prints.
var gateFormats = []string{"text", "json", "sarif"}

// gateFailOn has its own variable because its default differs from scan's.
var gateFailOn string

var gateCmd = &cobra.Command{
	Use:   "gate [path or URL]",
	Short: "Fail a build when findings reach a severity (equivalent to scan --fail-on high)",
	Long: `Scan a local directory or Git repository, print the report, and exit 1
when any finding is at or above the --fail-on severity. The default is high.

This runs the same scan as "cryptoscan scan --fail-on high". The one
difference from scan is that default: scan on its own fails only on CRITICAL
findings, which lets HIGH findings such as RSA-2048 key generation pass a
build. gate fails on HIGH and CRITICAL unless you choose another level. A
failOn set in a config file is used when --fail-on is not given; a file
found without --config can lower the threshold, not raise it above high.

Exit codes:
  0  none of the cases listed for 1
  1  at least one finding at or above the threshold, a file or directory
     that could not be read or analyzed, a config file found without
     --config that removed a finding at or above the threshold or does not
     parse, or the scan failed

Examples:
  cryptoscan gate .
  cryptoscan gate . --fail-on critical
  cryptoscan gate . --exclude baseline.json --baseline baseline.json
  cryptoscan gate . --format sarif > results.sarif
  cryptoscan gate https://github.com/org/repo`,
	Args: cobra.ExactArgs(1),
	RunE: runGate,
}

func init() {
	gateCmd.Flags().StringVar(&gateFailOn, "fail-on", defaultGateFailOn, "Exit 1 if findings at this severity or higher (info, low, medium, high, critical)")
	// The remaining flags are bound to the variables scan uses for them, with
	// the same defaults, so the pipeline reads them unchanged.
	gateCmd.Flags().StringVar(&baselineFile, "baseline", "", "Baseline JSON file - only report new findings")
	gateCmd.Flags().StringVarP(&outputFormat, "format", "f", "text", "Output format: text, json, sarif")
	gateCmd.Flags().StringVarP(&excludeGlobs, "exclude", "e", "", excludeUsage)
	gateCmd.Flags().StringVar(&ignorePatterns, "ignore", "", "Pattern IDs to ignore (comma-separated, e.g., \"RSA-001,CERT-*\")")
	gateCmd.Flags().StringVar(&ignoreCategories, "ignore-category", "", "Categories to ignore (comma-separated, e.g., \"Certificate,Library Import\")")
	gateCmd.Flags().StringVar(&configFile, "config", "", "Config file path (default: auto-detect .cryptoscan.yaml)")
	gateCmd.Flags().BoolVar(&noConfig, "no-config", false, "Do not read a config file; use only command-line options")
	gateCmd.Flags().BoolVar(&includeSkipped, "include-skipped", false, includeSkippedUsage)
	gateCmd.Flags().BoolVar(&includeDocs, "include-docs", false, includeDocsUsage)
	gateCmd.Flags().BoolVar(&noColor, "no-color", false, "Disable colored output")
}

func runGate(cmd *cobra.Command, args []string) error {
	return exitWith(gateTarget(cmd, args[0]))
}

// gateTarget scans target, prints the report, and returns the exit code
// gateExitCode decides.
func gateTarget(cmd *cobra.Command, target string) (int, error) {
	if !slices.Contains(gateFormats, outputFormat) {
		return 0, fmt.Errorf("gate prints text, json or sarif, not %q; for a CBOM, use cryptoscan cbom", outputFormat)
	}
	given := ""
	if cmd.Flags().Changed("fail-on") {
		given = gateFailOn
	}
	opts := pipelineOptions{
		failOn:  given,
		gate:    true,
		formats: gateFormats,
	}
	results, threshold, err := scanPipeline(cmd, target, opts)
	if err != nil {
		return 0, err
	}
	return gateExitCode(results, threshold, opts.gateThreshold()), nil
}
