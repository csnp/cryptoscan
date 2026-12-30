// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import "strings"

// documentationNames are the parts of a lowercased path that name a file, or a
// directory it is in, as documentation, as those of api-docs/app.py do.
var documentationNames = []string{
	"-documentation", "-docs", "_documentation", "_docs", "/docs/", "/documentation/",
}

// namedAsDocumentation reports whether f is withheld because of the path of
// its file. A trust finding is not: a listed key in a documentation directory
// is still a listed key. Neither is a finding in the target itself: the user
// asked for that file, and nothing else was searched.
func (s *Scanner) namedAsDocumentation(f Finding) bool {
	if s.config.IncludeDocs || f.IsTrust() || s.isTarget(f.File) {
		return false
	}
	path := strings.ToLower(s.relPath(f.File))
	for _, name := range documentationNames {
		if strings.Contains(path, name) {
			return true
		}
	}
	return false
}

// WithheldFinding is what is kept of a finding that is withheld because of the
// path of its file. A scan can withhold tens of thousands, so it is no more
// than a baseline needs to tell whether it accepts the finding.
type WithheldFinding struct {
	File      string
	PatternID string
	Source    string // The line of the match, as a report shows it
}

// withhold keeps the matches of one line that are withheld because of the path
// of their file. All the matches of a line come in one call, so what is left
// after deduplication is what Config.IncludeDocs would report. They need not be
// set against the findings in the report: of such a line it has trust findings
// only, and these are in a category of their own.
func (s *Scanner) withhold(matches []Finding) {
	if len(matches) == 0 {
		return
	}
	if len(matches) > 1 {
		matches = s.deduplicateFindings(matches)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range matches {
		kept := WithheldFinding{File: f.File, PatternID: f.PatternID}
		for _, line := range f.SourceContext.Lines {
			if line.IsMatch {
				kept.Source = line.Content
			}
		}
		s.documentationWithheld = append(s.documentationWithheld, kept)
	}
}

// withheldDocumentation returns what Results.DocumentationWithheld holds. A URL
// scan passes the directory of its clone, and the paths are given relative to
// it, as those of the findings are.
func (s *Scanner) withheldDocumentation(cloneRoot string) []WithheldFinding {
	if cloneRoot != "" {
		for i := range s.documentationWithheld {
			s.documentationWithheld[i].File = repoRelative(cloneRoot, s.documentationWithheld[i].File)
		}
	}
	return s.documentationWithheld
}
