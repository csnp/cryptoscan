// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// skippedFilesSection is the heading, in docs/how-it-works.md, of the table of
// the files that a scan leaves out for their names.
const skippedFilesSection = "### Files that are not scanned"

// The table has the kinds under the names, and in the order, that a report
// gives them. The rows after those are for files that a report names one by
// one. The scanner leaves out every name in the table, as the kind its row is
// for, and the table has the names that filesOfKind lists. The scanner reads
// the files that the paragraph below the table names as read.
func TestDocumentListsFilesNotScanned(t *testing.T) {
	page, err := os.ReadFile(howItWorks)
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(page), skippedFilesSection+"\n")
	if !found {
		t.Fatalf("%s has no section %q", howItWorks, skippedFilesSection)
	}
	section, _, _ = strings.Cut(section, "\n#")

	var kinds []string
	codeSpan := regexp.MustCompile("`([^`]+)`")
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if !strings.HasPrefix(line, "| ") || len(cells) != 2 || strings.TrimSpace(cells[0]) == "Kind" {
			continue
		}
		kind := strings.TrimSpace(cells[0])
		kinds = append(kinds, kind)
		var patterns []string
		for _, span := range codeSpan.FindAllStringSubmatch(cells[1], -1) {
			patterns = append(patterns, span[1])
		}
		if len(patterns) == 0 {
			t.Errorf("the row for %q names no file", kind)
		}

		for _, pattern := range patterns {
			dir := t.TempDir()
			writeFixture(t, filepath.Join(dir, strings.ReplaceAll(pattern, "*", "sample")), md5Source)
			results := scanWithConfig(t, Config{Target: dir, DefaultExcludes: DefaultExcludeGlobs})
			counted := slices.Equal(results.SkippedKinds, []SkippedKind{{Kind: kind, Files: 1}})
			if wantCounted := slices.Contains(kindOrder, kind); counted != wantCounted || !counted && len(results.SkippedFiles) != 1 || results.FilesScanned != 0 {
				t.Errorf("%s, in the row for %q: SkippedKinds = %+v, SkippedFiles = %+v and %d files scanned",
					pattern, kind, results.SkippedKinds, results.SkippedFiles, results.FilesScanned)
			}
		}
		for _, name := range filesOfKind[kind] {
			listed := func(pattern string) bool {
				return matchesInclude(strings.ToLower(pattern), strings.ToLower(name))
			}
			if !slices.ContainsFunc(patterns, listed) {
				t.Errorf("the row for %q has no name that covers %s: %v", kind, name, patterns)
			}
		}
	}
	if len(kinds) <= len(kindOrder) || !slices.Equal(kinds[:len(kindOrder)], kindOrder) {
		t.Errorf("the table has the kinds %q, want %q and then the files that a report names", kinds, kindOrder)
	}

	// The paragraph below the table names files that are read all the same.
	for _, name := range []string{"license_check.go", "license-checker", "PHOTO.JPG", "photo.webp"} {
		dir := t.TempDir()
		writeFixture(t, filepath.Join(dir, name), md5Source)
		results := scanWithConfig(t, Config{Target: dir, DefaultExcludes: DefaultExcludeGlobs})
		if !strings.Contains(section, "`"+name+"`") || results.FilesScanned != 1 {
			t.Errorf("%s: %d files scanned and SkippedKinds = %+v, want it read, as the document says of it by name",
				name, results.FilesScanned, results.SkippedKinds)
		}
	}
}
