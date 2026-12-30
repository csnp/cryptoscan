// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

const desCall = "from Crypto.Cipher import DES\nc = DES.new(k, DES.MODE_ECB)\n"

// severityIn scans a directory that holds content in the file name alone, with
// --include-docs, and returns the highest severity in the report.
func severityIn(t *testing.T, name, content string) string {
	t.Helper()
	out := runScanWith(t, fixtureTree(t, content, name), "--format", "json", "--include-docs")
	var report struct {
		Summary struct {
			BySeverity map[string]int `json:"bySeverity"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out.stdout), &report); err != nil {
		t.Fatalf("%s: not JSON: %v\n%s", name, err, out.stdout)
	}
	for _, severity := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		if report.Summary.BySeverity[severity] > 0 {
			return severity
		}
	}
	return "none"
}

// With --include-docs, gate passed on a weak cipher in docs/app.py and failed
// on the same code in api-docs/app.py. A source file is rated in a
// documentation folder as it is anywhere else.
func TestSourceInDocsKeepsItsSeverity(t *testing.T) {
	for _, name := range []string{
		"docs/app.py", "doc/app.py", "documentation/app.py", "wiki/app.py", "Docs/deep/app.py", "src/docs/app.py",
		"docs/app.lua", "docs/build-example", "docs/license_check.py", "docs/tests/app.py", "docs/test_app.py",
	} {
		dir := fixtureTree(t, desCall, name)
		if out := runAnyWith(t, gateCmd, dir); out.code != 0 {
			t.Errorf("gate over %s exited %d, want 0: the folder is left out by default", name, out.code)
		}
		// The folder "example" stands for one that has no meaning of its own.
		rest := filepath.Base(name)
		if name == "docs/tests/app.py" {
			rest = "tests/app.py"
		}
		want := severityIn(t, "example-code/"+rest, desCall)
		if got := severityIn(t, name, desCall); got != want || want == "none" {
			t.Errorf("%s with --include-docs: the highest severity is %s, want %s as outside the folder", name, got, want)
		}
	}
	for _, name := range []string{"docs/app.py", "api-docs/app.py", "docs/app.lua"} {
		if out := runAnyWith(t, gateCmd, fixtureTree(t, desCall, name), "--include-docs"); out.code != 1 {
			t.Errorf("gate --include-docs over %s exited %d, want 1", name, out.code)
		}
	}
}

// Text about the code is not the code. It is reported at MEDIUM at most.
func TestPageInDocsIsMediumAtMost(t *testing.T) {
	for _, name := range []string{
		"docs/guide.md", "docs/guide.rst", "docs/notes.txt", "docs/guide.adoc", "docs/index.html", "docs/README",
		"docs/README.md.erb", "docs/openapi.yaml", "wiki/Home", "guide.md",
	} {
		dir := fixtureTree(t, md5Call, name)
		if out := runAnyWith(t, gateCmd, dir, "--include-docs"); out.code != 0 {
			t.Errorf("gate --include-docs over %s exited %d, want 0:\n%s", name, out.code, out.stdout)
		}
		if out := runAnyWith(t, gateCmd, dir, "--include-docs", "--fail-on", "medium"); out.code != 1 {
			t.Errorf("gate --include-docs --fail-on medium over %s exited %d, want 1", name, out.code)
		}
		if got := severityIn(t, name, md5Call); got != "MEDIUM" {
			t.Errorf("%s: the highest severity is %s, want MEDIUM", name, got)
		}
	}
}

// The documentation folders are named, with the number of files left out in
// each, so that a user sees which code was not read. The exit code stays.
func TestEveryCommandNamesTheDocsFolders(t *testing.T) {
	dir := fixtureTree(t, md5Call, "docs/app.py", "docs/deep/wiki/a.md", "src/Wiki/b.js", "README.md", "docs/logo.png", "docs/yarn.lock")
	checkSays(t, dir, nil, "Nothing was checked: no files were scanned under "+dir,
		"6 files were not scanned because of their kind (documentation or text: 4, binary file: 1, lock file: 1). "+
			"Of the documentation or text files, 3 are in documentation folders: docs (2), src/Wiki (1). Scan documentation with --include-docs.")
	if out := runAnyWith(t, gateCmd, dir, "--fail-on", "info"); out.code != 0 {
		t.Errorf("gate exited %d, want 0", out.code)
	}
	one := fixtureTree(t, md5Call, "app.py", "docs/app.py")
	checkSays(t, one, nil, "1 file was not scanned because of its kind (documentation or text: 1). "+
		"It is in a documentation folder: docs. Scan documentation with --include-docs.")
	checkSays(t, one, []string{"--exclude", "docs/*"})
}

// Build scripts and settings are no pages, whatever their folder. gate passed
// on them in docs with --include-docs, and failed on them in ops.
func TestScriptsInDocsKeepTheirSeverity(t *testing.T) {
	const script, settings = "openssl enc -des-cbc -in a -out b\n", "ssl_protocols SSLv3;\nssl_ciphers RC4;\n"
	for name, content := range map[string]string{
		"Jenkinsfile": script, "Vagrantfile": script, "Jenkinsfile.release": script, "Dockerfile.dev": script,
		"BUILD.bazel": script, "Justfile": script, "app.dockerfile": script,
		"nginx.conf": settings, "app.ini": settings, "app.properties": settings, "app.cfg": settings,
		"my.cnf": settings, "app.config": settings,
	} {
		inDocs, elsewhere := severityIn(t, "docs/"+name, content), severityIn(t, "ops/"+name, content)
		if inDocs != elsewhere || (elsewhere != "CRITICAL" && elsewhere != "HIGH") {
			t.Errorf("%s: the highest severity is %s in docs and %s in ops, want the same, HIGH or CRITICAL", name, inDocs, elsewhere)
		}
	}
	if out := runAnyWith(t, gateCmd, fixtureTree(t, script, "docs/Jenkinsfile"), "--include-docs"); out.code != 1 {
		t.Errorf("gate --include-docs over docs/Jenkinsfile exited %d, want 1", out.code)
	}
	for _, name := range []string{
		"index.html", "openapi.yaml", "openapi.yml", "a.json", "a.xml", "a.toml", "a.css", "a.svg", "a.mdx", "a.j2", "a.tpl",
		"Makefile.md", "Dockerfile.j2", "Jenkinsfile.html", "INSTALL",
	} {
		if got := severityIn(t, "docs/"+name, script); got != "MEDIUM" {
			t.Errorf("docs/%s: the highest severity is %s, want MEDIUM", name, got)
		}
	}
}

// The findings that a baseline accepted hold their entries in it. When they
// were left out of the count, the withheld finding took the entry of the one in
// app.py, and the report said nothing of it.
func TestWithheldCountWhenEntryIsTaken(t *testing.T) {
	old := fixtureTree(t, md5Call, "api-docs/app.py")
	var report map[string]any
	if err := json.Unmarshal([]byte(runScanWith(t, old, "--format", "json", "--include-docs").stdout), &report); err != nil {
		t.Fatal(err)
	}
	// A baseline of 1.4.0 does not say which directory was scanned.
	delete(report, "metadata")
	report["scanTarget"] = "."
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	writeFixtureFile(t, baseline, string(data))

	dir := fixtureTree(t, md5Call, "app.py", "api-docs/app.py")
	if got := countsOf(t, dir, "--baseline", baseline); got.Summary.Total != 0 || got.Summary.Withheld != 1 {
		t.Errorf("%d findings and %d withheld, want 0 and 1", got.Summary.Total, got.Summary.Withheld)
	}
}
