// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
	"time"
)

// What is left of a line without its comments has the length of the line and
// the code at the same offsets, in each language's way of writing comments.
func TestWithoutCommentsKeepsTheCodeInPlace(t *testing.T) {
	for _, tc := range []struct {
		language, line string
		comments       []string
	}{
		{"python", `x = 1  # note`, []string{`# note`}},
		{"python", `x = "a # b"  # note`, []string{`# note`}},
		{"python", `x = 'it\'s # b'  # note`, []string{`# note`}},
		{"python", `x = 7 // 2`, nil},
		{"python", `x = "open # note`, []string{`# note`}},
		{"yaml", `url: h/#part # note`, []string{`# note`}},
		{"go", `x := "C:\\" // say "no"`, []string{`// say "no"`}},
		{"go", `x := '"' // say "no"`, []string{`// say "no"`}},
		{"go", `x := '\'' // don't`, []string{`// don't`}},
		{"go", "x := `a // b` // note", []string{`// note`}},
		{"go", `a /* b */ c /* d */ e // f`, []string{`/* b */`, `/* d */`, `// f`}},
		{"go", `a // b "c" /* d */ e`, []string{`// b "c" /* d */ e`}},
		{"go", `a /* b`, []string{`/* b`}},
		{"rust", `fn f(k: &'static K) {} // don't`, []string{`// don't`}},
		{"java", ` * AES-128 in a comment`, []string{`* AES-128 in a comment`}},
		{"java", ` */ f("AES-256");`, []string{`*/`}},
		{"c", `*mode = AES_256;`, nil},
		{"javascript", `f('https://h/', /* b */ 'c'); // d`, []string{`/* b */`, `// d`}},
		{"php", `f("a"); # note`, []string{`# note`}},
		{"xml", `<a/> <!-- b --> <c/>`, []string{`<!-- b -->`}},
		{"unknown", `a = b#c  # note`, []string{`# note`}},
		{"unknown", `a = 1 -- note`, []string{`-- note`}},
		{"unknown", `run --mode https://h/`, nil},
		{".m", `#define KEM_ALG "ML-KEM-768" // note`, []string{`// note`}},
		{".m", `load('https://h/', 'b') // note`, []string{`// note`}},
		{".S", `#define KEM_ALG "ML-KEM-768"`, nil},
		{".S", `mov r0, r1 # note`, []string{`# note`}},
		{".S", `mov x0, x1 // note`, []string{`// note`}},
		{".pyi", `x = n // 2; y = 3  # note`, []string{`# note`}},
		{".sage", `x = n // 2; y = 3  # note`, []string{`# note`}},
		{"go", `x := '' + 'é' // don't`, []string{`// don't`}},
		{"go", `x := '\u0023' // don't`, []string{`// don't`}},
	} {
		want := tc.line
		for _, comment := range tc.comments {
			if !strings.Contains(want, comment) {
				t.Fatalf("%q does not hold %q", tc.line, comment)
			}
			want = strings.Replace(want, comment, strings.Repeat(" ", len(comment)), 1)
		}
		if got := withoutComments(tc.line, tc.language); got != want {
			t.Errorf("%s: %q becomes\n%q, want\n%q", tc.language, tc.line, got, want)
		}
	}
}

// The time grows with the length of the line, also on a line where many quotes
// or comments are opened and none is closed. Eight times the length takes
// about eight times as long, where a search to the end of the line from each
// of them takes 64 times. The limit is between the two, since a busy machine
// makes single measurements uneven.
func TestWithoutCommentsIsLinear(t *testing.T) {
	const size, factor, limit = 32 << 10, 8, 24
	fastest := func(line, language string) time.Duration {
		best := time.Duration(1<<63 - 1)
		for i := 0; i < 7; i++ {
			start := time.Now()
			withoutComments(line, language)
			best = min(best, time.Since(start))
		}
		return best
	}
	for _, tc := range []struct{ language, unit string }{
		{"python", `\"a`},
		{"python", `\'a`},
		{"python", `\"a\'`},
		{"go", "\\`a"},
		{"go", `'a`},
		{"go", `\'\`},
		{"go", `'\u`},
		{"go", `/*/`},
		{"unknown", `a#//`},
	} {
		short := fastest(strings.Repeat(tc.unit, size/len(tc.unit)), tc.language)
		long := fastest(strings.Repeat(tc.unit, factor*size/len(tc.unit)), tc.language)
		if long > limit*short {
			t.Errorf("%s, a line of %q: %v for %d bytes and %v for %d times as many", tc.language, tc.unit, short, size, long, factor)
		}
	}
}
