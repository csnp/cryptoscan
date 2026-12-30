// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// A scan in which nothing was counted for the readiness score prints no score
// and no risk level, and says how many files it read. It printed 0.0% and
// CRITICAL, as for a project in which everything has to be replaced.
func TestTextShowsNoScoreWithoutFindings(t *testing.T) {
	clean, none, reviewed := t.TempDir(), t.TempDir(), t.TempDir()
	writeFixtureFile(t, filepath.Join(clean, "app.py"), "def f():\n    return 1\n")
	writeFixtureFile(t, filepath.Join(clean, "lib", "util.py"), "def g():\n    return 2\n")
	writeFixtureFile(t, filepath.Join(reviewed, "legacy.py"), "import hashlib\nh = hashlib.sha1(data)\n")
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	runAny(t, scanCmd, reviewed, "--stream=false", "--format", "json", "--output", baseline)

	const read2, read1, read0 = "2 files were read.", "1 file was read.", "0 files were read."
	const found, accepted, checked = "✓ No cryptographic findings detected", "✓ No new findings: 1 finding is in the baseline", "Nothing was checked: no files were scanned"
	for _, tt := range []struct {
		name   string
		cmd    *cobra.Command
		target string
		args   []string
		want   []string
	}{
		{"scan of a clean project", scanCmd, clean, nil, []string{read2, found}},
		{"gate on a clean project", gateCmd, clean, nil, []string{read2, found}},
		{"pqc on a clean project", pqcCmd, clean, nil, []string{read2}},
		{"scan with everything in the baseline", scanCmd, reviewed, []string{"--baseline", baseline}, []string{read1, accepted}},
		{"gate with everything in the baseline", gateCmd, reviewed, []string{"--baseline", baseline}, []string{read1, accepted}},
		{"scan of an empty folder", scanCmd, none, nil, []string{read0, checked}},
		{"pqc on an empty folder", pqcCmd, none, nil, []string{read0, checked}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := runAny(t, tt.cmd, tt.target, append([]string{"--no-color"}, tt.args...)...)
			if out.code != 0 {
				t.Errorf("exit code %d, want 0", out.code)
			}
			for _, want := range append(tt.want, "No findings to score, so there is no score.") {
				if !strings.Contains(out.stdout, want) {
					t.Errorf("the report does not say %q", want)
				}
			}
			for _, not := range []string{"Score:", "0.0%", "CRITICAL", "Level", "INVENTORY", "RECOMMENDATIONS", "assets discovered"} {
				if strings.Contains(out.stdout, not) {
					t.Errorf("the report says %q", not)
				}
			}
			if tt.want[len(tt.want)-1] == accepted && strings.Contains(out.stdout, found) {
				t.Errorf("the report says %q of a project with a finding in the baseline", found)
			}
			if t.Failed() {
				t.Log(out.stdout)
			}
		})
	}
}

// The JSON report of a project with nothing to score has every migrationScore
// key that 1.5.0 writes. The level is UNSCORED and not a risk level, and no
// text says that nothing was found, which is not so after a baseline.
func TestJSONKeepsScoreKeysWithoutFindings(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "app.py"), "def f():\n    return 1\n")
	for _, cmd := range []*cobra.Command{scanCmd, gateCmd, pqcCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			out := runAny(t, cmd, dir, "--format", "json").stdout
			var report any
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			got := map[string][]string{}
			jsonKinds(report, "", got)
			for _, row := range releaseTable(t, "json-no-findings.txt") {
				if strings.HasPrefix(row[0], ".migrationScore") && !slices.Equal(got[row[0]], row[1:]) {
					t.Errorf("%s is %v, in 1.5.0 a %s", row[0], got[row[0]], row[1])
				}
			}
			score := report.(map[string]any)["migrationScore"].(map[string]any)
			if score["score"] != 0.0 || score["totalCount"] != 0.0 || score["level"] != "UNSCORED" {
				t.Errorf("score %v, totalCount %v, level %v; want 0, 0, UNSCORED", score["score"], score["totalCount"], score["level"])
			}
			if strings.Contains(out, "assets discovered") {
				t.Errorf("the report says that no assets were discovered:\n%s", out)
			}
		})
	}
}

// A score of 0 is a score when findings were counted for it: two broken ciphers
// and nothing else give 0 and CRITICAL.
func TestScoreOfZeroIsShown(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "a.py"), "from Crypto.Cipher import DES\nc = DES.new(key)\n")
	writeFixtureFile(t, filepath.Join(dir, "b.py"), "from Crypto.Cipher import DES\nd = DES.new(key)\n")

	var report struct {
		MigrationScore struct {
			Score      float64 `json:"score"`
			Level      string  `json:"level"`
			TotalCount int     `json:"totalCount"`
		} `json:"migrationScore"`
	}
	if err := json.Unmarshal([]byte(runAny(t, scanCmd, dir, "--format", "json").stdout), &report); err != nil {
		t.Fatal(err)
	}
	if s := report.MigrationScore; s.Score != 0 || s.Level != "CRITICAL" || s.TotalCount != 2 {
		t.Errorf("score %v, level %s, totalCount %d; want 0, CRITICAL, 2", s.Score, s.Level, s.TotalCount)
	}
	if out := runAny(t, scanCmd, dir, "--no-color").stdout; !strings.Contains(out, " 0.0% [CRITICAL]") {
		t.Errorf("the text report does not show 0.0%% [CRITICAL]:\n%s", out)
	}
}

// A report that leaves its findings out says so, and has no line with a check
// mark that says there are none.
func TestReportSaysWhenFindingsWereLeftOut(t *testing.T) {
	low, narrative, safe, imports, both := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	writeFixtureFile(t, filepath.Join(safe, "a.py"), "h = hashlib.sha256(b\"x\")\n")
	writeFixtureFile(t, filepath.Join(imports, "a.py"), "from cryptography.fernet import Fernet\n")
	writeFixtureFile(t, filepath.Join(both, "a.py"), "import hashlib\nh = hashlib.sha256(b\"x\")\n")
	writeFixtureFile(t, filepath.Join(low, "a.py"), "h = hashlib.sha1(data)\n")
	writeFixtureFile(t, filepath.Join(narrative, "a.go"), "package a\n\nimport \"log\"\n\nfunc f() { log.Printf(\"generating an RSA key\") }\n")
	manifest := t.TempDir()
	writeFixtureFile(t, filepath.Join(manifest, "package.json"), `{"dependencies": {"crypto-js": "4.2.0"}}`)
	const below = "! No findings reported: what was found is below --min-severity"
	const ignored = "! No findings reported: what was found is left out by --ignore or --ignore-category"
	const lowest = "! No findings reported: what was found is below the minimum severity\n"
	settings := filepath.Join(t.TempDir(), "settings.yaml")
	writeFixtureFile(t, settings, "minSeverity: low\n")
	show := " are left out by default\n    Show them with: cryptoscan scan "
	for _, tt := range []struct {
		name, dir string
		args      []string
		want      string
	}{
		{"below --min-severity", low, []string{"--min-severity", "critical"}, below},
		{"library below --min-severity", manifest, []string{"--min-severity", "critical"}, below},
		{"SHA-2 below --min-severity", safe, []string{"--min-severity", "low"}, lowest},
		{"an import below --min-severity", imports, []string{"--min-severity", "low"}, lowest},
		{"SHA-2 below minSeverity", safe, []string{"--config", settings}, lowest},
		{"withheld", narrative, nil, "! No findings reported: 1 finding was withheld as documentation, log or comment text"},
		{"left out by --ignore", low, []string{"--ignore", "SHA1-*"}, ignored},
		{"library left out by --ignore-category", manifest, []string{"--ignore-category", "dependency"}, ignored},
		{"SHA-2 alone", safe, nil, "! No findings reported: SHA-2 and AES findings" + show + safe + " --include-quantum-safe\n"},
		{"an import alone", imports, nil, "! No findings reported: library imports" + show + imports + " --include-imports\n"},
		{"an import and SHA-2", both, nil, "! No findings reported: library imports, SHA-2 and AES findings" + show + both + " --include-imports --include-quantum-safe\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := runAny(t, scanCmd, tt.dir, append([]string{"--no-color"}, tt.args...)...).stdout
			if !strings.Contains(out, tt.want) || strings.Contains(out, "No cryptographic findings detected") {
				t.Errorf("want %q and no line that says nothing was detected:\n%s", tt.want, out)
			}
		})
	}
	if out := runAny(t, scanCmd, low, "--no-color", "--min-severity", "low").stdout; !strings.Contains(out, "SHA1-001") && !strings.Contains(out, "SHA-1") {
		t.Errorf("the fixture has no SHA-1 finding, so the cases above prove nothing:\n%s", out)
	}
}

// After a baseline the report still says what else was left out, and has no
// check mark: a finding below --min-severity can be new. The number of withheld
// findings stays in the JSON report.
func TestBaselineKeepsWhatWasLeftOut(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "old.py"), "c = DES.new(key)\n")
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	runAny(t, scanCmd, dir, "--stream=false", "--format", "json", "--output", baseline)
	check := func(want string, args ...string) {
		t.Helper()
		out := runAny(t, scanCmd, dir, append([]string{"--no-color", "--baseline", baseline}, args...)...).stdout
		if !strings.Contains(out, want) || strings.Contains(out, "✓ No new findings") != strings.Contains(want, "✓") {
			t.Errorf("want %q, and a check mark only there:\n%s", want, out)
		}
	}
	const headline = "! No findings reported: 1 finding is in the baseline, and "

	check("✓ No new findings: 1 finding is in the baseline")
	writeFixtureFile(t, filepath.Join(dir, "new.py"), "h = hashlib.sha1(data)\n")
	check(headline+"what else was found is below --min-severity", "--min-severity", "critical")
	check(headline+"what else was found is left out by --ignore or --ignore-category", "--ignore", "SHA1-*")

	writeFixtureFile(t, filepath.Join(dir, "new.py"), "")
	writeFixtureFile(t, filepath.Join(dir, "a.go"), "package a\n\nimport \"log\"\n\nfunc f() { log.Printf(\"generating an RSA key\") }\n")
	check(headline + "1 finding was withheld as documentation, log or comment text")
	var report struct {
		Summary struct {
			Narrative int `json:"narrativeSuppressedCount"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(runAny(t, scanCmd, dir, "--baseline", baseline, "--format", "json").stdout), &report); err != nil {
		t.Fatal(err)
	}
	if report.Summary.Narrative != 1 {
		t.Errorf("narrativeSuppressedCount is %d after a baseline, want 1", report.Summary.Narrative)
	}
}
