// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ExcludePattern returns the --exclude pattern that leaves out the file at rel,
// a slash-separated path from the scan root, and no other, but for one whose
// path is the text of the pattern. The "./" keeps it from matching the same
// path below another directory. A character that a pattern reads as a wildcard
// stands in it as a class of that character alone, as in "[*]".
//
// ok is false when there is no such pattern to give: a comma separates
// patterns, a space at the end is cut off, and a pattern with a line break or a
// no-break space in it cannot be copied as it is.
func ExcludePattern(rel string) (pattern string, ok bool) {
	if strings.Contains(rel, ",") || strings.HasSuffix(rel, " ") || !utf8.ValidString(rel) {
		return "", false
	}
	var b strings.Builder
	b.WriteString("./")
	for _, c := range rel {
		switch {
		case !unicode.IsPrint(c):
			return "", false
		case strings.ContainsRune("*?[", c):
			b.WriteString("[" + string(c) + "]")
		case c == '\\':
			b.WriteString(`\\`)
		default:
			b.WriteRune(c)
		}
	}
	return b.String(), true
}
