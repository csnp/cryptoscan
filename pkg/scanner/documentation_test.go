// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Findings in a file whose path names it as documentation, as api-docs/app.py
// does, were dropped without a word, while the file counted as scanned. They
// are withheld and counted, and IncludeDocs reports them.
func TestFindingsInDocsNamedFilesAreCounted(t *testing.T) {
	for name, withheld := range map[string]bool{
		"api-docs/app.py":              true,
		"api_docs/app.py":              true,
		"user-documentation/a/b/x.py":  true,
		"user_documentation/app.py":    true,
		"sign_docs.py":                 true,
		"a-docs.py":                    true,
		"src/API-Docs/App.py":          true,
		"src/sign-Documentation-v2.py": true,
		"src/app.py":                   false,
		"docsy/app.py":                 false,
		"apidocs/app.py":               false,

		// Code in these is not read, and a certificate is.
		"docs/server.crt":             true,
		"src/Documentation/a/web.crt": true,
		"doc/server.crt":              false,
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		writeFixture(t, path, md5Source)
		want := 0
		if withheld {
			want = 1
		}

		results := scanTarget(t, dir)
		if len(results.Findings) != 1-want || results.Summary.DocumentationSuppressed != want ||
			len(results.DocumentationWithheld) != want || results.FilesScanned != 1 {
			t.Errorf("%s: %d findings, %d counted as withheld and %d kept for the command, with %d files scanned; want %d, %d, %d and 1",
				name, len(results.Findings), results.Summary.DocumentationSuppressed, len(results.DocumentationWithheld), results.FilesScanned,
				1-want, want, want)
		}
		for _, f := range results.DocumentationWithheld {
			if f.File != path || f.PatternID != "MD5-001" {
				t.Errorf("%s: withheld %s in %s, want MD5-001 in %s", name, f.PatternID, f.File, path)
			}
		}

		results = scanWithConfig(t, Config{Target: dir, IncludeDocs: true})
		if len(results.Findings) != 1 || results.Summary.DocumentationSuppressed != 0 || len(results.DocumentationWithheld) != 0 {
			t.Errorf("%s with IncludeDocs: %d findings and %d withheld, want 1 and 0",
				name, len(results.Findings), results.Summary.DocumentationSuppressed)
		}
	}
}

// The name of the target withholds nothing: the user asked for that file, and
// nothing else was searched. In a scan of the directory it is in, its findings
// are withheld.
func TestTargetNameWithholdsNothing(t *testing.T) {
	for _, name := range []string{"sign_docs.py", "Sign-Documentation.py", "api-docs/app.py", "docs/server.crt", "web-docs.crt"} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		writeFixture(t, path, md5Source)
		for target, reported := range map[string]int{path: 1, dir: 0} {
			results := scanTarget(t, target)
			if len(results.Findings) != reported || results.Summary.DocumentationSuppressed != 1-reported || results.FilesScanned != 1 {
				t.Errorf("a scan of %s: %d findings and %d withheld, with %d files scanned; want %d, %d and 1",
					target, len(results.Findings), results.Summary.DocumentationSuppressed, results.FilesScanned, reported, 1-reported)
			}
		}
	}

	// Neither does the name of a directory that is the target.
	dir := filepath.Join(t.TempDir(), "api-docs")
	writeFixture(t, filepath.Join(dir, "app.py"), md5Source)
	if results := scanTarget(t, dir); len(results.Findings) != 1 || results.Summary.DocumentationSuppressed != 0 {
		t.Errorf("a scan of the directory api-docs: %d findings and %d withheld, want 1 and 0",
			len(results.Findings), results.Summary.DocumentationSuppressed)
	}
}

// IncludeDocs reads documentation and reports what it finds there. Findings in
// a directory called docs were dropped with it as well.
func TestIncludeDocsReportsDocumentation(t *testing.T) {
	dir := t.TempDir()
	names := []string{"README.py", "docs/app.py", "documentation/app.py", "docs/guide.md", "notes.txt"}
	for _, name := range names {
		writeFixture(t, filepath.Join(dir, name), md5Source)
	}
	if results := scanTarget(t, dir); results.FilesScanned != 1 || len(results.Findings) != 1 || results.Summary.DocumentationSuppressed != 0 {
		t.Errorf("%d files scanned with %d findings, and %d withheld; want README.py with its one, and none",
			results.FilesScanned, len(results.Findings), results.Summary.DocumentationSuppressed)
	}
	results := scanWithConfig(t, Config{Target: dir, IncludeDocs: true})
	if results.FilesScanned != len(names) || len(results.Findings) != len(names) {
		t.Errorf("IncludeDocs: %d files scanned with findings in %q, want all of %q", results.FilesScanned, md5Files(results), names)
	}
}

// The count is what IncludeDocs adds to the report. Two matches of one kind on
// one line are one finding, and what another setting leaves out is not in the
// report with IncludeDocs either. Of each finding, what a baseline is set
// against is kept, as the report with IncludeDocs has it.
func TestIncludeDocsAddsWithheldFindings(t *testing.T) {
	const source = "import hashlib\n" + // needs IncludeImports
		"a = hashlib.md5(b'a'); b = hashlib.md5(b'b')\n" + // two matches, one finding
		"m = Mac.getInstance('HmacSHA1'); n = Mac.getInstance('HmacMD5')\n" + // one finding, of HMAC-MD5
		"c = hashlib.sha1(b'c')\n" +
		"d = hashlib.sha256(b'd')\n" + // needs IncludeQuantumSafe
		"e = DES.new(k, DES.MODE_ECB)\n" +
		"h = hashlib.md5(b'h'); i = DES.new(h, DES.MODE_ECB)\n" + // two findings, of two categories
		"f = hashlib.md5(b'f')  # cryptoscan:ignore\n" +
		"g = hashlib.md5(b'g')  # cryptoscan:ignore MD5-001\n" +
		"print('the old release used MD5 here')\n" + // needs IncludeNarrative
		"# MD5 is no key derivation\n"
	dir := t.TempDir()
	withheld := filepath.Join(dir, "api-docs", "app.py")
	writeFixture(t, withheld, source)
	writeFixture(t, filepath.Join(dir, "src", "app.py"), source)
	bySource := func(a, b WithheldFinding) int {
		return strings.Compare(a.Source+a.PatternID, b.Source+b.PatternID)
	}

	for name, cfg := range map[string]Config{
		"no setting":         {},
		"IncludeNarrative":   {IncludeNarrative: true},
		"IncludeImports":     {IncludeImports: true},
		"IncludeQuantumSafe": {IncludeQuantumSafe: true},
		"MinSeverity":        {MinSeverity: SeverityCritical},
		"IgnoreIDs":          {IgnoreIDs: []string{"MD5-*"}},
		"IgnoreCategories":   {IgnoreCategories: []string{"Hash Function"}},
		"a config file":      {ConfigFile: &ConfigFileRules{IgnoreIDs: []string{"MD5-*"}}},
		"its minSeverity":    {ConfigFile: &ConfigFileRules{MinSeverity: SeverityHigh, HasMinSeverity: true}},
	} {
		cfg.Target, cfg.ContextLines = dir, 3
		results, err := New(cfg).Scan()
		if err != nil {
			t.Fatal(err)
		}
		cfg.IncludeDocs = true
		with, err := New(cfg).Scan()
		if err != nil {
			t.Fatal(err)
		}
		// Both files hold the same source, so each has half of the findings.
		if n := results.Summary.DocumentationSuppressed; n == 0 || n != len(with.Findings)-len(results.Findings) ||
			n != len(results.Findings) || n != len(results.DocumentationWithheld) {
			t.Errorf("%s: %d findings and %d withheld, of which %d are kept for the command, but %d findings with IncludeDocs",
				name, len(results.Findings), n, len(results.DocumentationWithheld), len(with.Findings))
		}
		var want []WithheldFinding
		for _, f := range with.Findings {
			if f.File == withheld {
				line := strings.Split(source, "\n")[f.Line-1]
				want = append(want, WithheldFinding{File: withheld, PatternID: f.PatternID, Source: line})
			}
		}
		slices.SortFunc(want, bySource)
		slices.SortFunc(results.DocumentationWithheld, bySource)
		if got := results.DocumentationWithheld; !slices.Equal(got, want) {
			t.Errorf("%s: kept %+v, want %+v", name, got, want)
		}
		// The other counts are of the file that is no documentation, as they
		// were when the findings were dropped.
		if got, want := with.Summary.NarrativeSuppressed, 2*results.Summary.NarrativeSuppressed; got != want {
			t.Errorf("%s: %d narrative matches withheld with IncludeDocs, want %d, twice the number without it", name, got, want)
		}
		if results.Config != nil && with.Config.FindingsRemoved.Total != 2*results.Config.FindingsRemoved.Total {
			t.Errorf("%s: the config file removed %d findings with IncludeDocs, want twice the %d without it",
				name, with.Config.FindingsRemoved.Total, results.Config.FindingsRemoved.Total)
		}
	}
}

// A match that needs another setting too is in neither number: no single
// setting would bring it back.
func TestMatchNeedingTwoSettingsNotCounted(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "api-docs", "app.py"), "print('the old release used MD5 here')\n")
	results := scanTarget(t, dir)
	if len(results.Findings) != 0 || results.Summary.DocumentationSuppressed != 0 || results.Summary.NarrativeSuppressed != 0 {
		t.Errorf("a narrative match: %d findings, %d and %d withheld, want none",
			len(results.Findings), results.Summary.DocumentationSuppressed, results.Summary.NarrativeSuppressed)
	}
	for _, cfg := range []Config{{IncludeDocs: true}, {IncludeNarrative: true}} {
		cfg.Target = dir
		results := scanWithConfig(t, cfg)
		if n := results.Summary.DocumentationSuppressed + results.Summary.NarrativeSuppressed; len(results.Findings) != 0 || n != 1 {
			t.Errorf("IncludeDocs %v: %d findings and %d withheld, want 0 and 1", cfg.IncludeDocs, len(results.Findings), n)
		}
	}

	writeFixture(t, filepath.Join(dir, "api-docs", "app.py"), md5Source)
	rules := &ConfigFileRules{IgnoreIDs: []string{"MD5-*"}}
	results = scanWithConfig(t, Config{Target: dir, ConfigFile: rules})
	if results.Summary.DocumentationSuppressed != 0 || results.Config.FindingsRemoved.Total != 0 || len(results.ConfigWithheld) != 0 {
		t.Errorf("a match that the config file removes: %d withheld and %+v removed, want none",
			results.Summary.DocumentationSuppressed, results.Config.FindingsRemoved)
	}
	results = scanWithConfig(t, Config{Target: dir, ConfigFile: rules, IncludeDocs: true})
	if results.Summary.DocumentationSuppressed != 0 || results.Config.FindingsRemoved.Total != 1 {
		t.Errorf("a match that the config file removes, with IncludeDocs: %d withheld and %d removed, want 0 and 1",
			results.Summary.DocumentationSuppressed, results.Config.FindingsRemoved.Total)
	}
}

// A listed certificate is reported whatever its directory is called, without
// IncludeDocs. Its other findings are withheld like those of any file there.
func TestTrustFindingIsNotWithheldForItsPath(t *testing.T) {
	leaf, _ := filepath.Glob(filepath.Join(trustFixture, "leaf", "*.crt"))
	if len(leaf) == 0 {
		t.Fatal("no leaf fixture")
	}
	data, err := os.ReadFile(leaf[0])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	names := []string{"api-docs/ca.crt", "docs/ca.crt", "src/ca.crt"}
	for _, name := range names {
		writeFixture(t, filepath.Join(dir, name), string(data))
	}
	results := scanTrust(t, Config{Target: dir})
	if n := len(trustFindings(results.Findings)); n != len(names) {
		t.Errorf("%d trust findings, want one in each of %q", n, names)
	}
	if n := len(results.Findings) - len(names); n == 0 || len(results.DocumentationWithheld) != 2*n {
		t.Errorf("%d other findings and %d withheld, want some in src/ca.crt and twice as many withheld",
			n, len(results.DocumentationWithheld))
	}
}

// A withheld finding is not streamed. The findings of a dependency manifest are
// not withheld, whatever its folder is called.
func TestWithheldForPathIsNotStreamed(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "api-docs", "app.py"), md5Source)
	writeFixture(t, filepath.Join(dir, "api-docs", "requirements.txt"), "pycryptodome==3.19.0\n")
	var streamed []string
	results := scanWithConfig(t, Config{Target: dir, OnFinding: func(f Finding) { streamed = append(streamed, filepath.Base(f.File)) }})
	if len(results.Findings) != 1 || !slices.Equal(streamed, []string{"requirements.txt"}) || results.Summary.DocumentationSuppressed != 1 {
		t.Errorf("%d findings, streamed from %q, and %d withheld; want the manifest's one, and one",
			len(results.Findings), streamed, results.Summary.DocumentationSuppressed)
	}
}

// JSON carries the count beside the one of narrative matches, also when it is
// 0, and does not carry the findings.
func TestWithheldFindingsInJSON(t *testing.T) {
	for name, count := range map[string]string{"api-docs/app.py": "1", "docsy/main.py": "0"} {
		dir := t.TempDir()
		writeFixture(t, filepath.Join(dir, name), md5Source)
		data, err := json.Marshal(scanTarget(t, dir))
		if err != nil {
			t.Fatal(err)
		}
		if want := `"narrativeSuppressedCount":0,"documentationSuppressedCount":` + count + `,`; !strings.Contains(string(data), want) ||
			strings.Contains(string(data), "app.py") {
			t.Errorf("a scan of %s: want %s and no word of app.py in %s", name, want, data)
		}
	}
}

// The paths in the report of a repository URL are the repository's own, also
// those of the findings kept for the command.
func TestURLScanWithheldPathsAreRelative(t *testing.T) {
	work := t.TempDir()
	writeFixture(t, filepath.Join(work, "api-docs", "app.py"), md5Source)
	results := scanTarget(t, serveGitRepository(t, work))
	if len(results.DocumentationWithheld) != 1 || results.DocumentationWithheld[0].File != "api-docs/app.py" {
		t.Errorf("withheld %+v, want one finding in api-docs/app.py", results.DocumentationWithheld)
	}
}
