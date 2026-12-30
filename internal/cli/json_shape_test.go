// Copyright 2025-2026 CyberSecurity NonProfit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// severityNumbers are the numbers a JSON report writes for the severities.
var severityNumbers = map[string]float64{"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// Each finding in a JSON report has its severity as a number, and as the name
// summary.bySeverity keys on. No key of a finding is
// null: one without a value is left out.
func TestJSONFindingsUseSummarySeverityNames(t *testing.T) {
	dir := t.TempDir()
	writeReviewedTree(t, dir, reviewedApp)
	writeFixtureFile(t, filepath.Join(dir, "src", "keys.py"), "key_size = 2048\n")

	out := runScanWith(t, dir, "--stream=false", "--format", "json")
	var report struct {
		Findings []map[string]any `json:"findings"`
		Summary  struct {
			BySeverity map[string]int `json:"bySeverity"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out.stdout), &report); err != nil {
		t.Fatalf("scan output is not JSON: %v\n%s", err, out.stdout)
	}
	if len(report.Findings) == 0 {
		t.Fatal("the fixture produced no findings")
	}

	counted := map[string]int{}
	withoutAlgorithm := 0
	for _, f := range report.Findings {
		name, _ := f["severityName"].(string)
		if number, ok := severityNumbers[name]; !ok || f["severity"] != number {
			t.Errorf("finding %v has severity %#v and severityName %#v, want a number and its name", f["id"], f["severity"], f["severityName"])
			continue
		}
		counted[name]++
		for key, value := range f {
			if value == nil {
				t.Errorf("finding %v has the value null for %s", f["id"], key)
			}
		}
		if _, ok := f["algorithm"]; !ok {
			withoutAlgorithm++
		}
	}
	for name, n := range counted {
		if report.Summary.BySeverity[name] != n {
			t.Errorf("%d findings have severity %q, summary.bySeverity says %d", n, name, report.Summary.BySeverity[name])
		}
	}
	if withoutAlgorithm == 0 {
		t.Error("no finding in the fixture names no algorithm, so a key without a value is not checked")
	}
}

// The gate, pqc and patterns commands write a severity the way scan does.
func TestEveryJSONOutputWritesBothSeverities(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "keys.go"),
		"package keys\n\nimport \"crypto/mlkem\"\n\nfunc key() { _, _ = mlkem.GenerateKey768() }\n")
	writeFixtureFile(t, filepath.Join(dir, "legacy.py"), "import hashlib\n\nh = hashlib.md5(data)\n")

	run := func(t *testing.T, target func() (int, error)) string {
		t.Helper()
		var err error
		out := captureStdout(func() { _, err = target() })
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, c := range []struct {
		name, key string
		output    func(t *testing.T) string
	}{
		{"gate", "findings", func(t *testing.T) string {
			resetGateFlags(t)
			if err := gateCmd.ParseFlags([]string{"--format", "json"}); err != nil {
				t.Fatal(err)
			}
			return run(t, func() (int, error) { return gateTarget(gateCmd, dir) })
		}},
		{"pqc", "pqcFindings", func(t *testing.T) string {
			resetScanFlags(t)
			outputFormat = "json"
			return run(t, func() (int, error) { return pqcTarget(pqcCmd, dir) })
		}},
		{"patterns", "patterns", func(t *testing.T) string {
			out, err := executePatterns(t, "patterns", "list", "--format", "json")
			if err != nil {
				t.Fatal(err)
			}
			return out
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := c.output(t)
			var report map[string]json.RawMessage
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("%s output is not JSON: %v\n%s", c.name, err, out)
			}
			var entries []map[string]any
			if err := json.Unmarshal(report[c.key], &entries); err != nil {
				t.Fatalf("%s: %v", c.key, err)
			}
			if len(entries) == 0 {
				t.Fatalf("%s is empty, so this test checked nothing:\n%s", c.key, out)
			}
			for _, e := range entries {
				name, _ := e["severityName"].(string)
				if number, ok := severityNumbers[name]; !ok || e["severity"] != number {
					t.Errorf("%v has severity %#v and severityName %#v, want a number and its name", e["id"], e["severity"], e["severityName"])
				}
			}
		})
	}
}

// A baseline loads, and its findings still match the scan, when each severity
// is a number, as scan writes it, and when it is a name.
func TestBaselineReadsSeverityNumberOrName(t *testing.T) {
	a := t.TempDir()
	writeReviewedTree(t, a, reviewedApp)
	baseline := writeBaseline(t, a)
	numbers, err := os.ReadFile(baseline)
	if err != nil {
		t.Fatal(err)
	}
	number := regexp.MustCompile(`"severity":\s*([0-4])\b`)
	if !number.Match(numbers) {
		t.Fatalf("the baseline has no severity written as a number:\n%s", numbers)
	}
	names := number.ReplaceAllFunc(numbers, func(m []byte) []byte {
		return []byte(`"severity": "` + scanner.Severity(number.FindSubmatch(m)[1][0]-'0').String() + `"`)
	})
	names = regexp.MustCompile(`"severityName":\s*"[A-Z]+",`).ReplaceAll(names, nil)

	for _, tc := range []struct {
		name string
		data []byte
	}{{"number", numbers}, {"name", names}} {
		t.Run(tc.name, func(t *testing.T) {
			saved := filepath.Join(t.TempDir(), "baseline.json")
			if err := os.WriteFile(saved, tc.data, 0o644); err != nil {
				t.Fatal(err)
			}
			b := t.TempDir()
			writeReviewedTree(t, b, reviewedApp)
			if got := scanTree(t, b, saved, filepath.Join(t.TempDir(), "out.json")); len(got) != 0 {
				t.Errorf("the baseline left %d findings new:\n  %s", len(got), describe(got))
			}
		})
	}
}
