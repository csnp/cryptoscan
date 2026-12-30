// Copyright 2025-2026 CyberSecurity NonProfit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// findingFiles returns the slash-separated paths, relative to root, of the
// files results has findings in, in path order.
func findingFiles(t *testing.T, root string, results *Results) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, f := range results.Findings {
		rel, err := filepath.Rel(root, f.File)
		if err != nil {
			t.Fatal(err)
		}
		seen[filepath.ToSlash(rel)] = true
	}
	files := make([]string, 0, len(seen))
	for f := range seen {
		files = append(files, f)
	}
	sort.Strings(files)
	return files
}

// The directories the default rules leave out used to be left out without a
// word: the results said how many files were scanned and nothing about the
// ones that were not. Each one is now listed with the rule that matched it
// and the number of files in it, and IncludeSkipped scans them.
func TestScanCountsDefaultSkippedDirectories(t *testing.T) {
	skipped := []string{
		".git/hooks/a.py",       // version control
		"examples/a.py",         // examples
		"fixtures/a.py",         // test data
		"testdata/a.py",         // test data
		"node_modules/pkg/a.py", // installed dependencies
		"vendor/mod/a.py",       // DefaultExcludeGlobs: vendor/*
		"web/dist/a.py",         // build output below the top level
	}
	root := writeRSATree(t, append([]string{"src/a.py"}, skipped...)...)

	results := scanWithConfig(t, Config{Target: root, DefaultExcludes: DefaultExcludeGlobs})
	want := SkippedDirectories{
		Files:       7,
		Directories: 7,
		Rules:       []string{".git", "dist", "examples", "fixtures", "node_modules", "testdata", "vendor"},
		Paths:       []string{".git", "examples", "fixtures", "node_modules", "testdata", "vendor", "web/dist"},
	}
	if !reflect.DeepEqual(results.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", results.Skipped, want)
	}
	if results.FilesScanned != 1 {
		t.Errorf("FilesScanned = %d, want 1 (src/a.py)", results.FilesScanned)
	}
	if got := findingFiles(t, root, results); !reflect.DeepEqual(got, []string{"src/a.py"}) {
		t.Errorf("findings in %q, want src/a.py only", got)
	}

	all := scanWithConfig(t, Config{Target: root, DefaultExcludes: DefaultExcludeGlobs, IncludeSkipped: true})
	none := SkippedDirectories{Rules: []string{}, Paths: []string{}}
	if !reflect.DeepEqual(all.Skipped, none) {
		t.Errorf("with IncludeSkipped, Skipped = %+v, want %+v", all.Skipped, none)
	}
	if all.FilesScanned != 1+len(skipped) {
		t.Errorf("with IncludeSkipped, FilesScanned = %d, want %d", all.FilesScanned, 1+len(skipped))
	}
	got := findingFiles(t, root, all)
	for _, rel := range []string{"src/a.py", "examples/a.py", "fixtures/a.py", "testdata/a.py"} {
		if !slices.Contains(got, rel) {
			t.Errorf("with IncludeSkipped, no finding in %s; findings in %q", rel, got)
		}
	}
}

// A directory named Dist was entered and the files directly in it were
// scanned, while Dist/sub was left out and counted under the rule dist: the
// walk looked the name up as written, and matched path rules such as /dist/
// against the lowercased path. The default rules now match a name only as
// written, so Dist is scanned with everything in it.
func TestDirectoryInOtherLetterCaseIsScanned(t *testing.T) {
	root := writeRSATree(t, "Dist/top.py", "Dist/sub/s.py")

	results := scanWithConfig(t, Config{Target: root, DefaultExcludes: DefaultExcludeGlobs})
	none := SkippedDirectories{Rules: []string{}, Paths: []string{}}
	if !reflect.DeepEqual(results.Skipped, none) {
		t.Errorf("Skipped = %+v, want %+v", results.Skipped, none)
	}
	if results.FilesScanned != 2 {
		t.Errorf("FilesScanned = %d, want 2 (Dist/top.py and Dist/sub/s.py)", results.FilesScanned)
	}
	if got, want := findingFiles(t, root, results), []string{"Dist/sub/s.py", "Dist/top.py"}; !reflect.DeepEqual(got, want) {
		t.Errorf("findings in %q, want %q", got, want)
	}
}

// Every directory name the default rules leave out, and every path a path
// rule names, matches only as written: written in capitals, it is scanned
// with everything in it, and nothing is counted as skipped.
func TestDefaultDirectoryRulesMatchCase(t *testing.T) {
	seen := map[string]bool{}
	for name := range skipDirNames {
		seen[name] = true
	}
	for _, pattern := range DefaultExcludeGlobs {
		if name, isDir := dirPattern(pattern); isDir {
			seen[name] = true
		}
	}
	for _, pattern := range skipPathPatterns {
		seen[strings.Trim(pattern, "/")] = true
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)

	none := SkippedDirectories{Rules: []string{}, Paths: []string{}}
	for _, name := range names {
		upper := strings.ToUpper(name)
		t.Run(upper, func(t *testing.T) {
			root := writeRSATree(t, upper+"/top.py", upper+"/sub/s.py")

			results := scanWithConfig(t, Config{Target: root, DefaultExcludes: DefaultExcludeGlobs})
			if results.FilesScanned != 2 || !reflect.DeepEqual(results.Skipped, none) {
				t.Errorf("FilesScanned = %d, Skipped = %+v, want 2 files scanned and nothing skipped",
					results.FilesScanned, results.Skipped)
			}
		})
	}
}

// A default pattern that names files still applies with IncludeSkipped; only
// the ones that name a directory and everything in it are lifted.
func TestIncludeSkippedKeepsFilePatterns(t *testing.T) {
	root := writeRSATree(t, "src/a.py", "src/b_gen.py", "vendor/c.py")
	defaults := []string{"vendor/*", "*_gen.py"}

	results := scanWithConfig(t, Config{Target: root, DefaultExcludes: defaults})
	want := SkippedDirectories{Files: 1, Directories: 1, Rules: []string{"vendor"}, Paths: []string{"vendor"}}
	if !reflect.DeepEqual(results.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", results.Skipped, want)
	}

	all := scanWithConfig(t, Config{Target: root, DefaultExcludes: defaults, IncludeSkipped: true})
	if got := findingFiles(t, root, all); !reflect.DeepEqual(got, []string{"src/a.py", "vendor/c.py"}) {
		t.Errorf("with IncludeSkipped, findings in %q, want src/a.py and vendor/c.py", got)
	}
}

// A directory that the user's exclude patterns name, or that the depth limit
// keeps out, is not counted: the user asked for it to be left out, and files
// below the depth limit would not be read either. One that the config file
// names as well is counted, since the default rules leave it out first. The
// report said nothing of it.
func TestSkippedDirectoriesHeedOtherRules(t *testing.T) {
	root := writeRSATree(t,
		"src/d.py",
		"examples/a.py",         // the user's --exclude names it
		"testdata/a.py",         // counted: the config file's ignore.files names it
		"fixtures/a.py",         // counted
		"fixtures/deep/b.py",    // below the depth limit
		"src/node_modules/c.py", // at the depth limit
	)

	cfg := Config{
		Target:       root,
		ExcludeGlobs: []string{"examples"},
		ConfigFile:   &ConfigFileRules{IgnoreFiles: []string{"testdata/*"}},
		MaxDepth:     2,
	}
	results := scanWithConfig(t, cfg)
	want := SkippedDirectories{
		Files:       2,
		Directories: 2,
		Rules:       []string{"fixtures", "testdata"},
		Paths:       []string{"fixtures", "testdata"},
	}
	if !reflect.DeepEqual(results.Skipped, want) || results.Config.PathsSkipped != (ConfigPathsSkipped{}) {
		t.Errorf("Skipped = %+v and PathsSkipped = %+v, want %+v and nothing", results.Skipped, results.Config.PathsSkipped, want)
	}

	// With IncludeSkipped the config file is what keeps it out.
	cfg.IncludeSkipped = true
	results = scanWithConfig(t, cfg)
	if results.Skipped.Directories != 0 || results.Config.PathsSkipped != (ConfigPathsSkipped{Directories: 1}) {
		t.Errorf("with IncludeSkipped, Skipped = %+v and PathsSkipped = %+v, want nothing and testdata",
			results.Skipped, results.Config.PathsSkipped)
	}
}

// The scan root is never skipped by the default rules, whatever it is called,
// so scanning a directory named examples counts nothing as skipped.
func TestScanRootIsNotCountedAsSkipped(t *testing.T) {
	root := writeRSATree(t, "examples/a.py")

	results := scanWithConfig(t, Config{Target: filepath.Join(root, "examples"), DefaultExcludes: DefaultExcludeGlobs})
	if results.FilesScanned != 1 || results.Skipped.Directories != 0 || results.Skipped.Files != 0 {
		t.Errorf("FilesScanned = %d, Skipped = %+v, want 1 file scanned and nothing skipped",
			results.FilesScanned, results.Skipped)
	}
}

// A URL scan clones the repository and walks the clone, whose .git directory
// the clone itself created. It was counted like a .git directory in a scanned
// folder, so a scan of a repository with nothing else left out reported, for
// example, "29 files in 1 directory were not scanned (default rules: .git)", and
// IncludeSkipped then scanned the clone's git metadata. The clone's .git is
// now neither counted nor walked; the repository's own directories are still
// counted, and a checkout's .git is still counted in a local scan.
func TestURLScanDoesNotCountCloneGitDir(t *testing.T) {
	work := writeRSATree(t, "src/a.py", "examples/b.py")
	url := serveGitRepository(t, work)

	results := scanWithConfig(t, Config{Target: url, DefaultExcludes: DefaultExcludeGlobs})
	want := SkippedDirectories{Files: 1, Directories: 1, Rules: []string{"examples"}, Paths: []string{"examples"}}
	if !reflect.DeepEqual(results.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", results.Skipped, want)
	}
	if results.FilesScanned != 1 {
		t.Errorf("FilesScanned = %d, want 1 (src/a.py)", results.FilesScanned)
	}

	all := scanWithConfig(t, Config{Target: url, DefaultExcludes: DefaultExcludeGlobs, IncludeSkipped: true})
	none := SkippedDirectories{Rules: []string{}, Paths: []string{}}
	if !reflect.DeepEqual(all.Skipped, none) {
		t.Errorf("with IncludeSkipped, Skipped = %+v, want %+v", all.Skipped, none)
	}
	if all.FilesScanned != 2 {
		t.Errorf("with IncludeSkipped, FilesScanned = %d, want 2 (src/a.py and examples/b.py)", all.FilesScanned)
	}
	files := map[string]bool{}
	for _, f := range all.Findings {
		files[f.File] = true
	}
	for _, sk := range all.SkippedFiles {
		files[sk.File] = true
	}
	for _, u := range all.UnanalyzedFiles {
		files[u.File] = true
	}
	got := make([]string, 0, len(files))
	for f := range files {
		got = append(got, f)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"examples/b.py", "src/a.py"}) {
		t.Errorf("with IncludeSkipped, the report names %q, want examples/b.py and src/a.py only", got)
	}

	// The checkout the repository was committed from has its own .git, which
	// is part of what a local scan of it walks.
	local := scanWithConfig(t, Config{Target: work, DefaultExcludes: DefaultExcludeGlobs})
	if want := []string{".git", "examples"}; !reflect.DeepEqual(local.Skipped.Paths, want) {
		t.Errorf("local scan: Skipped.Paths = %q, want %q", local.Skipped.Paths, want)
	}
}

// JSON always carries the skipped object, with zeros and empty arrays when
// nothing was skipped, so that a reader can tell "nothing skipped" from an
// older report without the field.
func TestSkippedDirectoriesAreAlwaysWritten(t *testing.T) {
	clean := t.TempDir()
	writeTestFile(t, clean, "main.go", "package main\n")
	data, err := json.Marshal(scanWithConfig(t, Config{Target: clean, DefaultExcludes: DefaultExcludeGlobs}))
	if err != nil {
		t.Fatal(err)
	}
	if want := `"skipped":{"files":0,"directories":0,"rules":[],"paths":[]}`; !strings.Contains(string(data), want) {
		t.Errorf("expected %s in JSON, got %s", want, data)
	}
}
