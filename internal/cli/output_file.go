// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/csnp/cryptoscan/pkg/analyzer"
	"github.com/csnp/cryptoscan/pkg/scanner"
)

// replacedFile is a file that is at the --output path when the scan comes to
// it. The scan reads it like any other file, and the run's report then
// replaces it.
type replacedFile struct {
	given string // the --output path as it was given

	mu    sync.Mutex
	paths []string // the paths under which the scan read it
}

// watchOutputFile has cfg's scan report to the replacedFile it returns. The
// file at path, the one given with --output, can be another one by the time
// the scan comes to it, so each file that was read is compared with the one
// that is there then.
func watchOutputFile(path string, cfg *scanner.Config) *replacedFile {
	r := &replacedFile{given: path}
	cfg.OnFileRead = func(path string, read os.FileInfo) {
		there, err := os.Stat(r.given)
		if err != nil || !there.Mode().IsRegular() || !os.SameFile(there, read) {
			return
		}
		// Several workers scan files at the same time.
		r.mu.Lock()
		r.paths = append(r.paths, path)
		r.mu.Unlock()
	}
	return r
}

// writeNote says that the scan read the file that the report has replaced, and
// how to keep such a file out of the next scan. An earlier report quotes the
// code it found, so a scan that reads it finds that code again. root is the
// scanned directory, and target what was scanned: no pattern keeps that out.
func (r *replacedFile) writeNote(w io.Writer, root, target string) {
	if r == nil || len(r.paths) == 0 {
		return
	}
	fmt.Fprintf(w, "cryptoscan: %s already existed, so it was scanned like any other file. This run's report has replaced it.\n", r.given)
	if slices.Contains(r.paths, target) {
		fmt.Fprintln(w, "cryptoscan: To keep a file that you scan, write the report to another path.")
		return
	}
	fmt.Fprint(w, "cryptoscan: To keep reports out of your scans, delete that file and write reports outside the scanned folder")
	if patterns, ok := r.excludePatterns(root); ok {
		fmt.Fprintf(w, ", or scan with: --exclude %s\n", analyzer.ShellQuote(patterns))
	} else {
		fmt.Fprintln(w, ".")
	}
}

// excludePatterns returns the value of an --exclude that leaves out the file
// under each path that the scan read it by, and what the command's own
// --exclude leaves out: of two such flags the last one counts. It returns false
// when no pattern can name one of the paths.
func (r *replacedFile) excludePatterns(root string) (string, bool) {
	var patterns []string
	for _, path := range r.paths {
		// The scan came to each path from root, so there is a way from one to
		// the other.
		rel, _ := filepath.Rel(root, path)
		pattern, ok := scanner.ExcludePattern(filepath.ToSlash(rel))
		if !ok {
			return "", false
		}
		patterns = append(patterns, pattern)
	}
	slices.Sort(patterns)
	if excludeGlobs != "" {
		patterns = append([]string{excludeGlobs}, patterns...)
	}
	return strings.Join(patterns, ","), true
}
