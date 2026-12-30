// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

// excludedBy reports whether --exclude, given argument, leaves out the file at
// rel. The command line splits the argument at commas and cuts off the spaces
// around each pattern.
func excludedBy(argument, rel string) bool {
	for _, pattern := range strings.Split(argument, ",") {
		if matchesExclude(strings.TrimSpace(pattern), rel, false) {
			return true
		}
	}
	return false
}

func TestExcludePatternNamesOneFile(t *testing.T) {
	for _, tt := range []struct {
		rel, want string
		others    []string
	}{
		{"findings.json", "./findings.json", []string{"old/findings.json", "findings.json.bak"}},
		{"reports/findings.json", "./reports/findings.json", []string{"findings.json", "old/reports/findings.json"}},
		{"[id].js", "./[[]id].js", []string{"i.js", "d.js"}},
		{"a*b?.json", "./a[*]b[?].json", []string{"ab1.json", "axb1.json"}},
		{`a\b.json`, `./a\\b.json`, []string{"ab.json", "a/b.json"}},
		{"x/**", "./x/[*][*]", []string{"x/a", "x/a/b"}},
		{"x/*", "./x/[*]", []string{"x/a", "x/a/b"}},
		{" a b", "./ a b", []string{"a b", " a b "}},
		{"é日本\ufffd.json", "./é日本\ufffd.json", []string{"e日本\ufffd.json"}},
		{"-o.json", "./-o.json", []string{"o.json"}},
	} {
		got, ok := ExcludePattern(tt.rel)
		if !ok || got != tt.want || !excludedBy(got, tt.rel) {
			t.Errorf("ExcludePattern(%q) = %q, %v, want %q; leaves the file out: %v",
				tt.rel, got, ok, tt.want, excludedBy(got, tt.rel))
		}
		for _, other := range tt.others {
			if excludedBy(got, other) {
				t.Errorf("ExcludePattern(%q) = %q leaves out %q too", tt.rel, got, other)
			}
		}
	}
}

// A "?" in place of the character that a pattern cannot hold would leave out
// other files as well, without a word.
func TestSomeFilesHaveNoExcludePattern(t *testing.T) {
	for _, rel := range []string{"a,b.json", "x,y/findings.json", "a b ", "a\nb.json", "a\tb.json",
		"a\u00a0.json", "a\xff.json"} {
		if got, ok := ExcludePattern(rel); ok || got != "" {
			t.Errorf("ExcludePattern(%q) = %q, %v, want none", rel, got, ok)
		}
	}
}

// Whatever is in the name of a file, a pattern leaves out that file and not the
// one whose name differs in one character, nor the one of that name in another
// directory.
func TestExcludePatternLeavesOutAFileOfAnyNameAlone(t *testing.T) {
	characters := []string{"a", "b", "*", "?", "[", "]", `\`, "^", "-", "!", ",", " ", ".", "'", `"`, "$",
		"\n", "\t", "\u00a0", "\ufffd", "\xff", "é", "日"}
	random := rand.New(rand.NewSource(1))
	name := func() string {
		for {
			var name string
			for n := 1 + random.Intn(6); n > 0; n-- {
				name += characters[random.Intn(len(characters))]
			}
			if name != "." && name != ".." {
				return name
			}
		}
	}
	patterns := 0
	for i := 0; i < 50000; i++ {
		rel := name()
		for n := random.Intn(3); n > 0; n-- {
			rel = name() + "/" + rel
		}
		pattern, ok := ExcludePattern(rel)
		if !ok {
			continue
		}
		patterns++
		if !excludedBy(pattern, rel) {
			t.Fatalf("ExcludePattern(%q) = %q does not leave the file out", rel, pattern)
		}
		// A wildcard stands in a class, so a pattern has a backslash only for
		// one in the name.
		if strings.Contains(pattern, `\`) && !strings.Contains(rel, `\`) {
			t.Fatalf("ExcludePattern(%q) = %q has a backslash that the name does not have", rel, pattern)
		}
		changed := []rune(rel)
		if at := random.Intn(len(changed)); changed[at] != '/' {
			changed[at] = []rune(characters[random.Intn(len(characters))])[0]
		}
		for _, other := range []string{"another folder/" + rel, string(changed)} {
			if other != rel && excludedBy(pattern, other) {
				t.Fatalf("ExcludePattern(%q) = %q leaves out %q too", rel, pattern, other)
			}
		}
	}
	if patterns < 5000 {
		t.Errorf("%d of 50000 names have a pattern, too few for this test", patterns)
	}
}
