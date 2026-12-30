// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"path"
	"path/filepath"
	"strings"
)

// anyDepth is the element of a pattern that stands for any number of
// directories, none included.
const anyDepth = "**"

// matchesInclude reports whether an --include pattern admits the file at rel,
// a path relative to the scan root. The rules are those of matchesExclude,
// with one difference: a pattern with a wildcard and no directory in it, such
// as "*.js" or "**/*.js", matches the names of files only, since it would
// otherwise admit everything in a directory called next.js. With "./" in
// front, as in "./*.js", it matches those in the scan root itself.
func matchesInclude(pattern, rel string) bool {
	name, fromRoot := strings.CutPrefix(filepath.ToSlash(pattern), "./")
	for strings.HasPrefix(name, anyDepth+"/") {
		name, fromRoot = strings.TrimPrefix(name, anyDepth+"/"), false
	}
	if !strings.Contains(name, "/") && strings.ContainsAny(name, `*?[`) {
		file := filepath.ToSlash(rel)
		if !fromRoot || name == anyDepth {
			file = path.Base(file)
		}
		matched, _ := path.Match(name, file)
		return matched || name == file
	}
	return matchesExclude(pattern, rel, false)
}

// matchesAtAnyDepth reports whether a pattern with anyDepth among its elements
// matches the path whose elements are parts, or a directory above it.
func matchesAtAnyDepth(pattern, parts []string) bool {
	for i := 0; i <= len(parts); i++ {
		if matchElements(pattern, parts[:i]) {
			return true
		}
	}
	return false
}

// matchElements reports whether the elements of a pattern match those of a
// path, all of them. Where an element does not fit, the last anyDepth before
// it takes one directory more, and the match goes on from there. Going back to
// an earlier one would gain nothing: it took as few directories as it could.
func matchElements(pattern, parts []string) bool {
	p, n := 0, 0
	star, from := -1, 0
	for n < len(parts) {
		if p < len(pattern) && pattern[p] == anyDepth {
			star, from = p, n
			p++
			continue
		}
		if p < len(pattern) {
			if matched, _ := path.Match(pattern[p], parts[n]); matched || pattern[p] == parts[n] {
				p++
				n++
				continue
			}
		}
		if star < 0 {
			return false
		}
		from++
		p, n = star+1, from
	}
	for p < len(pattern) && pattern[p] == anyDepth {
		p++
	}
	return p == len(pattern)
}
