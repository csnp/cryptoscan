// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"unicode/utf8"

	"github.com/csnp/cryptoscan/pkg/types"
)

// withoutComments returns line with a space for each byte of its comments, so
// that every offset in line holds in the result. Code after a block comment
// that ends on the line stays.
//
// A key length or a parameter set is read from the result, since a comment can
// name one that the code should use later, or must not use. That is why this
// differs from commentStartsAt, which decides whether a finding is withheld
// and so takes a language it does not know to have no comments. Here the cost
// of taking code for a comment is a finding with no level, and the cost of
// missing a comment is a wrong level, so an unknown language gets the usual
// markers.
func withoutComments(line, language string) string {
	syntax := commentSyntaxOf(language)
	code := []byte(line)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			code[i] = ' '
		}
	}

	// A line that goes on with a block comment, as in Javadoc
	if trimmed := strings.TrimSpace(line); syntax.star &&
		(trimmed == "*" || strings.HasPrefix(trimmed, "* ") || strings.HasPrefix(trimmed, "*/")) {
		blank(0, endOfComment(line, 0, "*/"))
	}

	unclosed := map[byte]bool{}
scan:
	for i := 0; i < len(line); i++ {
		if code[i] == ' ' {
			continue
		}
		if isQuote(line[i]) && !unclosed[line[i]] {
			end := 0
			if line[i] == '\'' && syntax.charQuote {
				end = endOfCharacter(line, i)
			} else if end = endOfString(line, i); end == i {
				// Every later quote of this kind follows a backslash, or it
				// would have ended the string, so none of those is closed
				// either, and the rest of the line is not searched again.
				unclosed[line[i]] = true
			}
			if end > i {
				i = end - 1
				continue
			}
		}
		for _, block := range syntax.blocks {
			if strings.HasPrefix(line[i:], block[0]) {
				end := endOfComment(line, i+len(block[0]), block[1])
				blank(i, end)
				i = end - 1
				continue scan
			}
		}
		for _, marker := range syntax.anywhere {
			if strings.HasPrefix(line[i:], marker) {
				blank(i, len(line))
				break scan
			}
		}
		for _, marker := range syntax.afterSpace {
			if strings.HasPrefix(line[i:], marker) && (i == 0 || isSpaceByte(line[i-1])) {
				blank(i, len(line))
				break scan
			}
		}
	}
	return string(code)
}

// commentSyntax is how a language writes comments.
type commentSyntax struct {
	// anywhere and afterSpace open a comment that runs to the end of the
	// line, the second only at the start of the line or after a space.
	anywhere, afterSpace []string
	// blocks are the pairs that open and close a comment.
	blocks [][2]string
	// star is set when a line of a block comment can start with "*".
	star bool
	// charQuote is set when a single quote holds one character, so that the
	// one in &'static str does not open a string.
	charQuote bool
}

// commentSyntaxOf returns the syntax of language, which is the extension of the
// file for one the analyzer has no name for.
func commentSyntaxOf(language string) commentSyntax {
	slashStar := [][2]string{{"/*", "*/"}}
	switch strings.ToLower(language) {
	case "go", "java", "c", "cpp", "csharp", "swift", "kotlin", "rust":
		return commentSyntax{anywhere: []string{"//"}, blocks: slashStar, star: true, charQuote: true}
	case "javascript", "typescript", "json", ".m":
		return commentSyntax{anywhere: []string{"//"}, blocks: slashStar, star: true}
	case "php":
		return commentSyntax{anywhere: []string{"//"}, afterSpace: []string{"#"}, blocks: slashStar, star: true}
	case ".s":
		// "#define" is code, and "# " starts a comment on some processors
		return commentSyntax{anywhere: []string{"//"}, afterSpace: []string{"# "}, blocks: slashStar, star: true}
	case "python", ".pyi", ".sage":
		return commentSyntax{anywhere: []string{"#"}}
	case "ruby", "shell", "yaml", "toml":
		return commentSyntax{afterSpace: []string{"#"}}
	case "markdown", "xml":
		return commentSyntax{blocks: [][2]string{{"<!--", "-->"}}}
	default:
		return commentSyntax{afterSpace: []string{"#", "//", "-- "}, blocks: slashStar}
	}
}

// endOfComment returns the offset after the first closer in line from from on,
// or the end of the line when the comment does not end on it.
func endOfComment(line string, from int, closer string) int {
	if at := strings.Index(line[from:], closer); at >= 0 {
		return from + at + len(closer)
	}
	return len(line)
}

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// endOfString returns the offset after the string literal that opens at start,
// or start when it is not closed on the line.
func endOfString(line string, start int) int {
	for i := start + 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case line[start]:
			return i + 1
		}
	}
	return start
}

// endOfCharacter returns the offset after the character literal that opens at
// start, such as '#' or '\u0023', or start when the quote opens none.
func endOfCharacter(line string, start int) int {
	at := start + 1
	if strings.HasPrefix(line[at:], `\'`) {
		if strings.HasPrefix(line[at:], `\''`) {
			return at + len(`\''`)
		}
		return start
	}
	if strings.HasPrefix(line[at:], `\`) {
		if next := strings.IndexByte(line[at:], '\''); next > 0 {
			return at + next + 1
		}
		return start
	}
	c, size := utf8.DecodeRuneInString(line[at:])
	if at += size; c != '\'' && at < len(line) && line[at] == '\'' {
		return at + 1
	}
	return start
}

// matchIn returns the text of code, which withoutComments made of f's line,
// at the place where f matched. It is shorter than f.Match when the match
// runs into a comment, and empty when it starts in one.
func matchIn(code string, f *types.Finding) string {
	start := f.Column - 1
	return strings.TrimSpace(code[start : start+len(f.Match)])
}
