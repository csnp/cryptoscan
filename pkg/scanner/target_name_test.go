// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"os"
	"slices"
	"testing"
)

// The name of a pipe says nothing about what a program writes to it, and
// /dev/stdin is called "stdin" whatever it holds, a file too. A rule on names
// kept them out of the scan all the same, as `scan /dev/stdin --include '*.py'`
// did, and the run passed with nothing read.
func TestPipeIsReadWhateverItsName(t *testing.T) {
	for name, cfg := range map[string]Config{
		"include patterns": {IncludeGlobs: []string{"*.py"}},
		"exclude patterns": {ExcludeGlobs: []string{"*"}},
		"default patterns": {DefaultExcludes: []string{"*"}},
		"ignore.files":     {ConfigFile: &ConfigFileRules{IgnoreFiles: []string{"*"}}},
	} {
		for from, fromFile := range map[string]bool{"a pipe": false, "an open file": true} {
			cfg.Target = descriptorTarget(t, md5Source, fromFile)
			results := scanWithConfig(t, cfg)
			if results.FilesScanned != 1 || len(md5Findings(results)) != 1 {
				t.Errorf("%s, %s: %d files scanned and %d MD5 findings, want 1 and 1",
					name, from, results.FilesScanned, len(md5Findings(results)))
			}
		}
		cfg.Target = os.DevNull
		if results := scanWithConfig(t, cfg); results.FilesScanned != 1 {
			t.Errorf("%s, a device: %d files scanned, want 1", name, results.FilesScanned)
		}
	}
}

// A target that is one file and that a rule of the scanner's own left out for
// its name gave a report of nothing, and the run passed. The file is listed
// with the rule, unless a pattern of the user's leaves it out. In a scan of
// the directory it is in, it is not listed as one that was not analyzed.
func TestTargetLeftOutForItsNameIsNotAnalyzed(t *testing.T) {
	for name, reason := range map[string]string{
		"README.md":          "files of this kind are not scanned: documentation or text",
		"notes.txt":          "files of this kind are not scanned: documentation or text",
		"symbols.map":        "files of this kind are not scanned: source map",
		"APP.CSS.MAP":        "files of this kind are not scanned: source map",
		"logo.png":           "files of this kind are not scanned: binary file",
		"app.jar":            "files of this kind are not scanned: binary file",
		"table.dat":          "files of this kind are not scanned: binary file",
		"inter.woff2":        "files of this kind are not scanned: binary file",
		"intro.mp4":          "files of this kind are not scanned: binary file",
		"yarn.lock":          "files of this kind are not scanned: lock file",
		"Cargo.Lock":         "files of this kind are not scanned: lock file",
		"packages.lock.json": "files of this kind are not scanned: lock file",
		"pnpm-lock.yaml":     "files of this kind are not scanned: lock file",
		"flake.lock":         "files of this kind are not scanned: the name matches *.lock",
		"app.py.bak":         "files of this kind are not scanned: backup or disabled copy",
		"app.py.orig":        "files of this kind are not scanned: backup or disabled copy",
		"app.py.disabled":    "files of this kind are not scanned: backup or disabled copy",
		"PKG-INFO":           "files of this kind are not scanned: package metadata",
		"METADATA":           "files of this kind are not scanned: package metadata",
		"APP.MIN.JS":         "minified: the file name ends in .min.js",
		"build.gradle":       "dependency manifest: the scanner does not read this format",
	} {
		dir := t.TempDir()
		path := writeTestFile(t, dir, name, md5Source)
		scan := func(cfg Config) *Results {
			cfg.DefaultExcludes = DefaultExcludeGlobs
			return scanWithConfig(t, cfg)
		}

		results := scan(Config{Target: path})
		if !slices.Equal(results.UnanalyzedFiles, []UnanalyzedFile{{File: path, Reason: reason}}) ||
			len(results.SkippedFiles) != 0 || results.FilesScanned != 0 {
			t.Errorf("%s: unanalyzedFiles = %+v, skippedFiles = %+v and %d files scanned, want it listed once, as not analyzed: %s",
				name, results.UnanalyzedFiles, results.SkippedFiles, results.FilesScanned, reason)
		}

		named := &ConfigFileRules{IgnoreFiles: []string{name}}
		for rule, cfg := range map[string]Config{
			"its directory as the target":   {Target: dir},
			"include patterns":              {Target: path, IncludeGlobs: []string{"*.go"}},
			"exclude patterns":              {Target: path, ExcludeGlobs: []string{name}},
			"ignore.files":                  {Target: path, ConfigFile: named},
			"exclude patterns and the file": {Target: path, ExcludeGlobs: []string{name}, ConfigFile: named},
		} {
			results := scan(cfg)
			if got := results.UnanalyzedFiles; len(got) != 0 {
				t.Errorf("%s with %s: unanalyzedFiles = %+v, want none", name, rule, got)
			}
			// The report says what the config file kept out of the scan, and
			// not what the command line had left out already.
			want := 1
			if len(cfg.ExcludeGlobs) > 0 {
				want = 0
			}
			if cfg.ConfigFile != nil && results.Config.PathsSkipped.Files != want {
				t.Errorf("%s with %s: ignore.files kept %d files out of the scan, want %d", name, rule, results.Config.PathsSkipped.Files, want)
			}
		}
	}
}
