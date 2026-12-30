// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package strength_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/analyzer"
	"github.com/csnp/cryptoscan/pkg/patterns"
	"github.com/csnp/cryptoscan/pkg/strength"
	"github.com/csnp/cryptoscan/pkg/types"
)

// reportedNames returns every algorithm name a scan can report, with what
// reports it: a detection pattern, or the import of a known library. The names
// of parameter sets are not here, because ParameterSet returns only names the
// table has.
func reportedNames() map[string]string {
	names := map[string]string{}
	for _, p := range patterns.NewMatcher().Patterns() {
		if p.Algorithm != "" {
			names[strength.Name(&types.Finding{Algorithm: p.Algorithm, KeySize: p.KeySize})] = p.ID
		}
	}
	for _, lib := range analyzer.KnownCryptoLibraries {
		// A library with several algorithms is reported under all their
		// names together, and what the code uses of them is not known.
		// TestOfGivesNoLevelToAListOfAlgorithms covers those.
		if len(lib.Algorithms) == 1 {
			names[lib.Algorithms[0]] = "library " + lib.Package
		}
	}
	return names
}

// Every algorithm name a report can carry has a strength with its source, or a
// reason to have none. A pattern for a new algorithm fails here until one of
// the two is written down.
func TestEveryAlgorithmHasLevelOrReason(t *testing.T) {
	names := reportedNames()
	if len(names) < 40 {
		t.Fatalf("only %d algorithm names; the patterns were not walked", len(names))
	}
	for name, by := range names {
		_, hasLevel := strength.Levels[name]
		reason, hasReason := strength.NoLevel[name]
		switch {
		case !hasLevel && !hasReason:
			t.Errorf("%s (%s) has no row in levels and no reason in noLevel", name, by)
		case hasLevel && hasReason:
			t.Errorf("%s (%s) is in both levels and noLevel", name, by)
		case hasReason && reason == "":
			t.Errorf("%s (%s) is in noLevel without a reason", name, by)
		}
	}
}

// Every row is for a name a scan can report. A row no scan reaches would be a
// value nobody checks.
func TestEveryRowIsForAReportedName(t *testing.T) {
	names := reportedNames()
	algorithms := map[string]bool{}
	for _, p := range patterns.NewMatcher().Patterns() {
		algorithms[p.Algorithm] = true
	}
	reported := func(name string) bool {
		if _, ok := names[name]; ok {
			return true
		}
		for algorithm := range algorithms {
			if strength.ParameterSet(algorithm, name, name) == name {
				return true
			}
		}
		return false
	}
	for name := range strength.Levels {
		if !reported(name) {
			t.Errorf("levels has %s, which no scan reports", name)
		}
	}
	for name := range strength.NoLevel {
		if !reported(name) {
			t.Errorf("noLevel has %s, which no scan reports", name)
		}
	}
	if reported("ML-KEM-640") {
		t.Error("ML-KEM-640 counts as reported, so this test proves nothing")
	}
}

// Every value names the standard and the place in it that gives the value.
func TestEveryValueHasASource(t *testing.T) {
	cites := func(source string) bool {
		return (strings.HasPrefix(source, "FIPS ") || strings.HasPrefix(source, "SP 800-")) &&
			strings.Contains(source, ", section ")
	}
	for name, level := range strength.Levels {
		if (level.ClassicalBits > 0) != (level.ClassicalBitsSource != "") {
			t.Errorf("%s: %d classical bits with source %q", name, level.ClassicalBits, level.ClassicalBitsSource)
		}
		if level.ClassicalBits > 0 && !cites(level.ClassicalBitsSource) {
			t.Errorf("%s: the source of its classical bits cites no section: %q", name, level.ClassicalBitsSource)
		}
		if level.Category < 0 || level.Category > 5 {
			t.Errorf("%s: category %d is not one of the NIST categories", name, level.Category)
		}
		if !cites(level.CategorySource) {
			t.Errorf("%s: the source of its category cites no section: %q", name, level.CategorySource)
		}
	}
}

// Of returns nothing for a finding that names no parameter set or key size,
// whatever its family.
func TestOfGivesNoLevelToAFamily(t *testing.T) {
	names := make([]string, 0, len(strength.NoLevel))
	for name := range strength.NoLevel {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if level, ok := strength.Of(&types.Finding{Algorithm: name}); ok {
			t.Errorf("Of(%s) = %+v, want none", name, level)
		}
	}
	if _, ok := strength.Of(&types.Finding{Algorithm: "ML-KEM", ParameterSet: "ML-KEM-1024"}); !ok {
		t.Error("Of(ML-KEM-1024) gives none")
	}
}

// A library that provides several algorithms is reported under all their
// names, which is not an algorithm with a strength.
func TestOfGivesNoLevelToAListOfAlgorithms(t *testing.T) {
	lists := 0
	for _, lib := range analyzer.KnownCryptoLibraries {
		if len(lib.Algorithms) < 2 {
			continue
		}
		lists++
		name := strings.Join(lib.Algorithms, ", ")
		if level, ok := strength.Of(&types.Finding{Algorithm: name}); ok {
			t.Errorf("Of(%s), from library %s, = %+v, want none", name, lib.Package, level)
		}
	}
	if lists < 10 {
		t.Errorf("only %d libraries with several algorithms; the list was not walked", lists)
	}
}
