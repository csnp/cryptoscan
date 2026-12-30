// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
)

// scannedFiles scans with cfg and returns the files it searched, as
// slash-separated paths from the target and in name order. A target that is
// one file is returned as ".".
func scannedFiles(t *testing.T, cfg Config) []string {
	t.Helper()
	var mu sync.Mutex
	files := []string{}
	cfg.OnFileScanned = func(path string) {
		rel, err := filepath.Rel(cfg.Target, path)
		if err != nil {
			rel = path
		}
		mu.Lock()
		files = append(files, filepath.ToSlash(rel))
		mu.Unlock()
	}
	if results := scanWithConfig(t, cfg); results.FilesScanned != len(files) {
		t.Fatalf("%d files scanned, and the callback was given %d", results.FilesScanned, len(files))
	}
	slices.Sort(files)
	return files
}

// "**" as an element of a pattern stands for any number of directories, none
// included. It stood for one directory, whatever it was called.
func TestTwoStarsMatchAnyDirectories(t *testing.T) {
	for _, tt := range []struct {
		pattern string
		rel     string
		isDir   bool
		want    bool
	}{
		// In front, the rest is looked for at the root and at every depth.
		{"**/gen/*", "gen/app.py", false, true},
		{"**/gen/*", "a/gen/app.py", false, true},
		{"**/gen/*", "a/b/gen/deep/app.py", false, true},
		{"**/gen/*", "gen", true, true},
		{"**/gen/*", "a/b/gen", true, true},
		{"**/gen/*", "a/gen", false, false}, // a file, not a directory
		{"**/gen/*", "a/generated/app.py", false, false},
		{"**/*_test.go", "c_test.go", false, true},
		{"**/*_test.go", "a/b/c_test.go", false, true},
		{"**/*_test.go", "a/b/c.go", false, false},
		{"**/a/b.py", "a/b.py", false, true},
		{"**/a/b.py", "x/y/a/b.py", false, true},
		{"**/a/b.py", "a/x/b.py", false, false},
		{"./**/a/b.py", "x/a/b.py", false, true},

		// In the middle, it can stand for no directory at all.
		{"src/**/*.py", "src/app.py", false, true},
		{"src/**/*.py", "src/a/b/app.py", false, true},
		{"src/**/*.py", "src/a/b/app.go", false, false},
		{"src/**/*.py", "lib/src/app.py", false, false},
		{"src/**/*.py", "app.py", false, false},
		{"src/**/gen/*", "src/gen/app.py", false, true},
		{"src/**/gen/*", "src/a/b/gen", true, true},
		{"src/**/gen/*", "src/a/b/app.py", false, false},

		// The first place where the rest fits can be the wrong one.
		{"a/**/b/c.py", "a/b/x/b/c.py", false, true},
		{"a/**/b/**/c.py", "a/x/b/y/b/z/c.py", false, true},
		{"a/**/b/**/c.py", "a/x/y/z/c.py", false, false},
		{"**/x/y/z.py", "x/x/y/x/y/z.py", false, true},

		// What it names keeps the rules for a directory: everything in it goes
		// with it.
		{"src/**/b", "src/a/b", true, true},
		{"src/**/b", "src/a/b/app.py", false, true},
		{"src/**/", "src/a/app.py", false, true},
		{"src/**/", "lib/app.py", false, false},

		// Alone, it is everything but the scanned directory itself.
		{"**", "app.py", false, true},
		{"**", "a/b/app.py", false, true},
		{"**", "a", true, true},
		{"**/*", "app.py", false, true},
		{"**/*", "a", true, true},
		{"**/**", "app.py", false, true},
		{"**/", "app.py", false, true},
		{"./**", "app.py", false, true},
		{"**/**/*", "app.py", false, true},
		{"**", ".", true, false},
		{"**/*", ".", true, false},

		// Inside an element, two stars mean what one means.
		{"**.py", "a/app.py", false, true},
		{"src/**.py", "src/app.py", false, true},
		{"src/**.py", "src/a/app.py", false, false},

		// An element that is the name itself matches it, whatever it holds.
		{"**/[id].js", "app/[id].js", false, true},
		{"app/**/[id]/page.js", "app/a/[id]/page.js", false, true},
		{"app/**/[id]/page.js", "app/a/[slug]/page.js", false, false},
	} {
		if got := matchesExclude(tt.pattern, tt.rel, tt.isDir); got != tt.want {
			t.Errorf("matchesExclude(%q, %q, isDir=%v) = %v, want %v", tt.pattern, tt.rel, tt.isDir, got, tt.want)
		}
	}
}

// Each pattern was compared with a file's name alone, so --include with a
// folder in it scanned nothing, and the run passed.
func TestIncludePatternsNameFoldersAndPaths(t *testing.T) {
	all := []string{
		"app.py", "lib/src/d.py", "next.js/e.py", "next.js/f.js",
		"setup.go", "src/app.py", "src/deep/er/b.py", "src/deep/er/c.go",
	}
	inSrc := []string{"src/app.py", "src/deep/er/b.py", "src/deep/er/c.go"}
	anySrc := append([]string{"lib/src/d.py"}, inSrc...)
	python := []string{"app.py", "lib/src/d.py", "next.js/e.py", "src/app.py", "src/deep/er/b.py"}
	dir := writeRSATree(t, all...)

	for _, tt := range []struct {
		pattern string
		want    []string
	}{
		// A name at any depth: a file, or a directory with everything in it.
		{"app.py", []string{"app.py", "src/app.py"}},
		{"src", anySrc},
		{"next.js", []string{"next.js/e.py", "next.js/f.js"}},
		{"py", []string{}},

		// A pattern with a wildcard and no folder in it is for file names, so
		// it does not admit everything in a directory called next.js.
		{"*.py", python},
		{"**/*.py", python},
		{"**/**/*.py", python},
		{"*.js", []string{"next.js/f.js"}},
		{"**/*.js", []string{"next.js/f.js"}},
		{"**/**/*.js", []string{"next.js/f.js"}},
		{"[as]pp.py", []string{"app.py", "src/app.py"}},
		{"[n]ext.js", []string{}},
		{"?ext.js", []string{}},

		// A directory with everything in it.
		{"src/*", anySrc},
		{"src/**", anySrc},
		{"src/", anySrc},
		{"**/src/*", anySrc},
		{"next.*/*", []string{"next.js/e.py", "next.js/f.js"}},
		{"src/deep/*", []string{"src/deep/er/b.py", "src/deep/er/c.go"}},

		// "./" in front stands for the scanned directory itself. Two stars
		// after it stand for any number of directories again.
		{"./app.py", []string{"app.py"}},
		{"./*.py", []string{"app.py"}},
		{"./*.js", []string{}},
		{"./*", []string{"app.py", "setup.go"}},
		{"./next.js", []string{"next.js/e.py", "next.js/f.js"}},
		{"./src", inSrc},
		{"./src/*", inSrc},
		{"./src/**", inSrc},
		{"./src/**/*.py", []string{"src/app.py", "src/deep/er/b.py"}},
		{"./**", all},
		{"./**/*.py", python},
		{"./**/src/*", anySrc},

		// A path from the scanned directory.
		{"src/app.py", []string{"src/app.py"}},
		{"src/*.py", []string{"src/app.py"}},
		{"src/deep", []string{"src/deep/er/b.py", "src/deep/er/c.go"}},
		{"src/**/*.py", []string{"src/app.py", "src/deep/er/b.py"}},
		{"deep/er/b.py", []string{}},

		{"*", all},
		{"**", all},
		{"**/*", all},
		{"other/*", []string{}},
		{"", []string{}},
	} {
		if got := scannedFiles(t, Config{Target: dir, IncludeGlobs: []string{tt.pattern}}); !slices.Equal(got, tt.want) {
			t.Errorf("--include %q scanned %q, want %q", tt.pattern, got, tt.want)
		}
	}

	// One of several patterns is enough, and --exclude has the last word.
	got := scannedFiles(t, Config{Target: dir, IncludeGlobs: []string{"lib/*", "src/**/*.py"}, ExcludeGlobs: []string{"src/deep/*"}})
	if want := []string{"lib/src/d.py", "src/app.py"}; !slices.Equal(got, want) {
		t.Errorf("--include lib/*,src/**/*.py --exclude src/deep/* scanned %q, want %q", got, want)
	}
}

// --exclude and ignore.files read "**" in the same way, and leave out what
// --include admits.
func TestTwoStarsInExcludeAndIgnoreFiles(t *testing.T) {
	all := []string{
		"a/b/gen/app.py", "a/gen/app.py", "app.py", "gen/app.py",
		"src/app.py", "src/deep/er/b.py", "src/deep/er/c.go",
	}
	dir := writeRSATree(t, all...)
	for pattern, want := range map[string][]string{
		"**/gen/*":    {"app.py", "src/app.py", "src/deep/er/b.py", "src/deep/er/c.go"},
		"src/**/*.py": {"a/b/gen/app.py", "a/gen/app.py", "app.py", "gen/app.py", "src/deep/er/c.go"},
		"**/er/c.go":  {"a/b/gen/app.py", "a/gen/app.py", "app.py", "gen/app.py", "src/app.py", "src/deep/er/b.py"},
		"**":          {},
		"**/*":        {},
	} {
		for setting, cfg := range map[string]Config{
			"--exclude":    {ExcludeGlobs: []string{pattern}},
			"ignore.files": {ConfigFile: &ConfigFileRules{IgnoreFiles: []string{pattern}}},
		} {
			cfg.Target = dir
			if got := scannedFiles(t, cfg); !slices.Equal(got, want) {
				t.Errorf("%s %q scanned %q, want %q", setting, pattern, got, want)
			}
		}
		rest := []string{}
		for _, file := range all {
			if !slices.Contains(want, file) {
				rest = append(rest, file)
			}
		}
		if got := scannedFiles(t, Config{Target: dir, IncludeGlobs: []string{pattern}}); !slices.Equal(got, rest) {
			t.Errorf("--include %q scanned %q, want %q", pattern, got, rest)
		}
	}
}

// A target that is one file is matched by its name, whatever folder it is in,
// since the pattern's path starts at the target.
func TestPatternsMatchFileTargetByName(t *testing.T) {
	dir := writeRSATree(t, "src/app.py")
	target := filepath.Join(dir, "src", "app.py")
	for pattern, want := range map[string]bool{
		"*.py": true, "app.py": true, "**/*.py": true, "**/app.py": true, "*": true, "**": true,
		"*.go": false, "src": false, "src/*": false, "src/app.py": false,
	} {
		if got := len(scannedFiles(t, Config{Target: target, IncludeGlobs: []string{pattern}})) == 1; got != want {
			t.Errorf("--include %q: %s scanned: %v, want %v", pattern, target, got, want)
		}
		if got := len(scannedFiles(t, Config{Target: target, ExcludeGlobs: []string{pattern}})) == 0; got != want {
			t.Errorf("--exclude %q: %s left out: %v, want %v", pattern, target, got, want)
		}
	}
}

// Windows separates the folders of a path with "\", and people type a pattern
// as they type a path. On every other system "\" is not a separator: it takes
// the special meaning from the character after it.
func TestBackslashSeparatesOnWindowsOnly(t *testing.T) {
	windows := runtime.GOOS == "windows"
	for _, pattern := range []string{`src\*`, `src\app.py`, `.\src\*`, `src\**\*.py`, `**\src\*`} {
		if got := matchesExclude(pattern, "src/app.py", false); got != windows {
			t.Errorf("matchesExclude(%q, src/app.py) = %v, want %v", pattern, got, windows)
		}
		if got := matchesInclude(pattern, "src/app.py"); got != windows {
			t.Errorf("matchesInclude(%q, src/app.py) = %v, want %v", pattern, got, windows)
		}
	}
	for _, name := range []string{"[id].py", "*.py"} {
		if got := matchesInclude(`\`+name, name); got == windows {
			t.Errorf(`matchesInclude(\%s, %s) = %v, want %v`, name, name, got, !windows)
		}
	}
}
