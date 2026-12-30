// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// reportOpenings holds the first lines of what CryptoScan writes, by kind. A
// file that started with one of them was taken for a saved report.
var reportOpenings = map[string]string{
	"JSON report":  "{\n  \"tool\": {\n    \"name\": \"CryptoScan\",\n    \"version\": \"1.5.0\"\n  },\n",
	"SARIF report": "{\n  \"version\": \"2.1.0\",\n  \"runs\": [{\"tool\": {\"driver\": {\"name\": \"CryptoScan\"}},\n",
	"CBOM":         "{\n  \"bomFormat\": \"CycloneDX\",\n  \"metadata\": {\"tools\": [{\"vendor\": \"CSNP\", \"name\": \"CryptoScan\"}]},\n",
	"CSV report": "ID,Severity,Type,Category,Algorithm,Key Size,Quantum Risk,Confidence,File,Line,Column,Match," +
		"Language,File Type,Purpose,Description,Remediation,Impact,Effort,Tags,Priority Score\n",
	"text report": "\n╔═════════════════════════════════════╗\n║     CRYPTOGRAPHIC SCAN RESULTS      ║\n" +
		"║          QRAMM CryptoScan           ║\n╚═════════════════════════════════════╝\n",
	"streamed text":           "  Scanning... (findings appear as discovered)\n\n",
	"streamed text in colour": "\x1b[36m\x1b[1m  ⏳ Scanning...\x1b[0m \x1b[2m(findings appear as discovered)\x1b[0m\n\n",
	"banner": "\n\x1b[36m\x1b[1m  ╔═════════╗\n  ║ ███████ ║\n  ╚═════════╝\x1b[0m\n\n" +
		"\x1b[34m  Crypto Scan: QRAMM Cryptographic Discovery\x1b[0m\n",
}

// A file that the rules on names and directories admit is searched, also when
// it starts like a report CryptoScan wrote. Such a file was left out, so that
// gate passed on the calls in it.
func TestFilesThatStartLikeAReportAreSearched(t *testing.T) {
	for kind, opening := range reportOpenings {
		for _, name := range []string{"legacy.py", "main.go", "findings.json", "results.sarif", "findings.csv", "scan-output.log", "setup"} {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			writeFixture(t, path, opening+md5Source)
			line := strings.Count(opening, "\n") + 2

			results := scanTarget(t, dir)

			found := md5Findings(results)
			if len(found) != 1 || found[0].File != path || found[0].Line != line || results.FilesScanned != 1 ||
				len(results.SkippedFiles) != 0 || len(results.UnanalyzedFiles) != 0 {
				t.Errorf("%s with the start of a %s: MD5 findings %+v, filesScanned %d, skippedFiles %+v, unanalyzedFiles %+v; want one finding on line %d, 1 file scanned and none left out",
					name, kind, found, results.FilesScanned, results.SkippedFiles, results.UnanalyzedFiles, line)
			}
		}
	}
}

// The same goes for a dependency manifest.
func TestManifestThatStartsLikeAReportIsRead(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "package.json"),
		"{\n  \"tool\": {\"name\": \"CryptoScan\"},\n  \"dependencies\": {\"crypto-js\": \"4.2.0\"}\n}\n")

	results := scanTarget(t, dir)

	if len(results.Findings) != 1 || results.Findings[0].Match != "crypto-js" || len(results.SkippedFiles) != 0 {
		t.Errorf("findings = %+v, skippedFiles = %+v; want crypto-js and none left out", results.Findings, results.SkippedFiles)
	}
}

// The file that standard output goes to can be in the folder that is scanned.
// What it held when the run began is searched, and what the run itself writes
// to it is not.
func TestStandardOutputFileIsSearchedAsItWasWhenTheRunBegan(t *testing.T) {
	const printed = "  sha1 = hashlib.sha1(b\"b\")\n"
	for _, tt := range []struct {
		held string
		md5  int
	}{
		{"", 0},
		{md5Source, 1},
		{"import hashlib\nh = hashlib.md5", 1}, // the last byte belongs to the match
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "scan.log")
		writeFixture(t, path, tt.held)
		stdout, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		// Another file of that name is searched whole.
		other := filepath.Join(dir, "other", "scan.log")
		writeFixture(t, other, printed)
		writeFixture(t, path, tt.held+printed)

		for _, target := range []string{dir, path} {
			results, err := New(Config{Target: target, MinSeverity: SeverityInfo, Stdout: stdout}).Scan()
			if err != nil {
				t.Fatal(err)
			}
			inOther := 0
			for _, f := range results.Findings {
				if f.File == other {
					inOther++
				} else if !strings.Contains(f.Match, "md5") {
					t.Errorf("held %q, target %s: finding %s on line %d of what the run printed", tt.held, target, f.ID, f.Line)
				}
			}
			files := 1
			if target == dir {
				files = 2
				if inOther == 0 {
					t.Errorf("held %q: no finding in %s", tt.held, other)
				}
			}
			if found := md5Findings(results); len(found) != tt.md5 || results.FilesScanned != files ||
				len(results.SkippedFiles)+len(results.UnanalyzedFiles) != 0 {
				t.Errorf("held %q, target %s: MD5 findings %+v, filesScanned %d, skippedFiles %+v, unanalyzedFiles %+v; want %d, %d and none left out",
					tt.held, target, found, results.FilesScanned, results.SkippedFiles, results.UnanalyzedFiles, tt.md5, files)
			}
		}
	}
}

// A pattern that starts with "./" names a path from the scan root, as its help
// says of every pattern that holds a "/". It matched that name at any depth.
func TestPatternWithALeadingDotSlashNamesAPathFromTheScanRoot(t *testing.T) {
	for _, tt := range []struct {
		pattern, rel string
		isDir, want  bool
	}{
		{"./app.py", "app.py", false, true},
		{"./app.py", "lib/app.py", false, false},
		{"app.py", "lib/app.py", false, true},
		{"./*.py", "app.py", false, true},
		{"./*.py", "lib/app.py", false, false},
		{"./vendor", "vendor", true, true},
		{"./vendor", "vendor/a.go", false, true},
		{"./vendor", "lib/vendor", true, false},
		{"./vendor/*", "vendor", true, true},
		{"./vendor/*", "vendor/a.go", false, true},
		{"./vendor/*", "lib/vendor", true, false},
		{"./vendor/*", "lib/vendor/a.go", false, false},
		{"vendor/*", "lib/vendor/a.go", false, true},
		{"./lib/vendor/*", "lib/vendor/a.go", false, true},
		{"./", "app.py", false, false},
	} {
		if got := matchesExclude(tt.pattern, tt.rel, tt.isDir); got != tt.want {
			t.Errorf("matchesExclude(%q, %q, %v) = %v, want %v", tt.pattern, tt.rel, tt.isDir, got, tt.want)
		}
	}
}

// ignore.files in a configuration file reads such a pattern the same way.
func TestIgnoreFilesPatternWithALeadingDotSlash(t *testing.T) {
	dir := t.TempDir()
	below := filepath.Join(dir, "lib", "app.py")
	writeFixture(t, filepath.Join(dir, "app.py"), md5Source)
	writeFixture(t, below, md5Source)
	results := scanWithConfig(t, Config{Target: dir, ConfigFile: &ConfigFileRules{IgnoreFiles: []string{"./app.py"}}})
	if found := md5Findings(results); len(found) != 1 || found[0].File != below {
		t.Errorf("MD5 findings %+v, want the one in %s alone", found, below)
	}
}
