// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"sort"
)

// The kinds of file that the scanner leaves out by name, beside binaryKind and
// sourceMapKind, which were built from other files.
const (
	documentationKind = "documentation or text"
	lockFileKind      = "lock file"
	backupKind        = "backup or disabled copy"
	metadataKind      = "package metadata"
)

// kindOrder is the order in which a report gives the kinds.
var kindOrder = []string{
	documentationKind, binaryKind, sourceMapKind, lockFileKind, backupKind, metadataKind,
}

// SkippedKind is a kind of file that the scanner leaves out, which it tells by
// the file's name, and the number of such files in the scanned directory.
type SkippedKind struct {
	Kind  string `json:"kind"`
	Files int    `json:"files"`
}

// IsDocumentation reports whether these are the files that Config.IncludeDocs
// scans.
func (k SkippedKind) IsDocumentation() bool {
	return k.Kind == documentationKind
}

// IsDocumentation reports whether the file is a target that the scanner leaves
// out as documentation, which Config.IncludeDocs scans.
func (u UnanalyzedFile) IsDocumentation() bool {
	return u.Reason == kindReason+documentationKind
}

// countKind counts the file at path as one that is left out because of its
// kind. A target is not counted, since Scan lists it as not analyzed.
func (s *Scanner) countKind(path, kind string) {
	if s.isTarget(path) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kinds == nil {
		s.kinds = make(map[string]int)
	}
	s.kinds[kind]++
}

// patternKind returns the kind of a file that only a default pattern leaves
// out. The one in DefaultExcludeGlobs that names files of no other kind is
// "*.lock". A program that calls the scanner can pass more of them.
func patternKind(pattern string) string {
	if pattern == "*.lock" {
		return lockFileKind
	}
	return "the name matches " + pattern
}

// skippedKinds returns what Results.SkippedKinds reports: the kinds in their
// fixed order, and after them the default patterns in name order.
func (s *Scanner) skippedKinds() []SkippedKind {
	rank := func(kind string) int {
		if i := slices.Index(kindOrder, kind); i >= 0 {
			return i
		}
		return len(kindOrder)
	}
	kinds := make([]SkippedKind, 0, len(s.kinds))
	for kind, files := range s.kinds {
		kinds = append(kinds, SkippedKind{Kind: kind, Files: files})
	}
	sort.Slice(kinds, func(i, j int) bool {
		a, b := kinds[i].Kind, kinds[j].Kind
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		return a < b
	})
	return kinds
}
