// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

// Package strength gives the security strength of an algorithm as a standard
// states it, and reads from a source line which parameter set or key length
// the line names.
//
// The CBOM and the JSON report take their values from here, so they cannot
// disagree. Every value is a row of the table in table.go, with its source.
// None is estimated for a family of algorithms, and none is worked out from
// the digits in a name.
package strength

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/csnp/cryptoscan/pkg/types"
)

// Level is the strength a standard gives an algorithm at one parameter set or
// key size.
type Level struct {
	// ClassicalBits is the strength in bits against an attacker without a
	// quantum computer. It is 0 when the standard gives no number. FIPS 203,
	// 204 and 205 give none for their parameter sets: strength "is not
	// described by a single number, such as '128 bits of security'".
	ClassicalBits       int
	ClassicalBitsSource string

	// Category is the NIST security strength category, from 1 to 5, or 0 when
	// the algorithm meets none of them, as in the CycloneDX field
	// nistQuantumSecurityLevel.
	Category       int
	CategorySource string
}

// Of returns the strength of the algorithm a finding names, and false when
// there is none to give: the finding does not say which parameter set or key
// size is used, or no standard gives a figure. The list noLevel has the
// reason for each name.
func Of(f *types.Finding) (Level, bool) {
	level, ok := levels[Name(f)]
	return level, ok
}

// Name returns the name of a finding's algorithm, with the parameter set or
// key size when the finding has one, as in ML-KEM-1024 and RSA-2048.
func Name(f *types.Finding) string {
	switch {
	case f.ParameterSet != "":
		return f.ParameterSet
	case f.Algorithm != "" && f.KeySize > 0:
		return f.Algorithm + "-" + strconv.Itoa(f.KeySize)
	default:
		return f.Algorithm
	}
}

// Identifier returns the part of a finding's algorithm name that tells the
// parameter set or key length from the others of its family, which is what
// CycloneDX puts in parameterSetIdentifier: 1024 for ML-KEM-1024, SHA2-128s
// for SLH-DSA-SHA2-128s, 256 for AES-256-GCM and 2048 for RSA-2048. It is
// empty when the finding has neither.
func Identifier(f *types.Finding) string {
	if f.ParameterSet != "" {
		fam := families[f.Algorithm]
		return strings.TrimSuffix(strings.TrimPrefix(f.ParameterSet, fam.prefix), fam.suffix)
	}
	if f.Algorithm != "" && f.KeySize > 0 {
		return strconv.Itoa(f.KeySize)
	}
	return ""
}

// family is an algorithm whose strength depends on a parameter set or key
// length that source code writes next to its name.
type family struct {
	// name finds the algorithm's name, in the spellings the detection
	// patterns match, and set finds the name with what identifies a set.
	name, set *regexp.Regexp
	// identifier builds the identifier from the groups of set.
	identifier func(groups []string) string
	// The name of a set is its identifier between prefix and suffix.
	prefix, suffix string
}

func newFamily(name, set string, identifier func([]string) string, prefix, suffix string) family {
	return family{
		name:       regexp.MustCompile(`(?i)` + name),
		set:        regexp.MustCompile(`(?i)` + name + set),
		identifier: identifier,
		prefix:     prefix,
		suffix:     suffix,
	}
}

// families is keyed on the algorithm names the detection patterns report. An
// identifier is not checked against the table here: ParameterSet drops a name
// the table does not know, such as ML-KEM-640.
var families = map[string]family{
	// Go's crypto/mlkem names the set at the end of the identifiers it
	// exports, as in mlkem.GenerateKey768.
	"ML-KEM": newFamily(`ml[-_]?kem`, `(?:[-_]?|\.[a-z]+)([0-9]+)`, number, "ML-KEM-", ""),
	"ML-DSA": newFamily(`ml[-_]?dsa`, `[-_]?([0-9]+)`, number, "ML-DSA-", ""),
	"FN-DSA": newFamily(`fn[-_]?dsa`, `[-_]?([0-9]+)`, number, "FN-DSA-", ""),

	// The final s (small signatures) or f (fast signing) is part of the name
	// of every set. A number without it may be something else:
	// SLH_DSA_SHA2_256_PREHASH_SHA2_128S is the set SHA2-128s, for a message
	// that is hashed with SHA2-256 first.
	"SLH-DSA": newFamily(`slh[-_]?dsa`,
		`[-_.]?(?:pure[-_])?(?:(sha2|shake)[-_]?)?([0-9]+)[-_]?([sf])(?:[^a-z0-9]|$)`,
		func(groups []string) string {
			hash, size, variant := strings.ToUpper(groups[1]), groups[2], strings.ToLower(groups[3])
			if hash != "" {
				hash += "-"
			}
			return hash + size + variant
		}, "SLH-DSA-", ""),

	"AES":     aesFamily(""),
	"AES-GCM": aesFamily("-GCM"),
	"AES-ECB": aesFamily("-ECB"),
}

// aesFamily reads an AES key length, which stands before or after the mode of
// operation, as in AES-256-GCM and AES-GCM-256.
func aesFamily(mode string) family {
	return newFamily(`aes`, `[-_]?(?:(?:gcm|cbc|ctr|ccm|ecb)[-_]?)?([0-9]+)`, number, "AES-", mode)
}

// number is the identifier of a set that is told from the others by a number.
func number(groups []string) string { return groups[1] }

// ParameterSet returns the parameter set, or for AES the key length, of
// algorithm that a source line names, as the name a report gives it:
// ML-KEM-1024, SLH-DSA-SHA2-128s or AES-256. match is the text in line that a
// detection pattern matched.
//
// A match can stop before the set, as at the module path in
// "from circl.kem.mlkem import mlkem768", so the set is looked for on the
// whole line. The result is empty when the line names no set or more than
// one, as "AES-128/192/256" does, because the finding stands for the line and
// does not say which is used.
//
// It is also empty when match does not name the algorithm as its standard
// does, or names the submission beside it. A pattern reports Kyber as ML-KEM,
// and Kyber768 is not ML-KEM-768.
func ParameterSet(algorithm, match, line string) string {
	fam, ok := families[algorithm]
	if !ok || !fam.name.MatchString(match) || submission.MatchString(match) {
		return ""
	}
	found := ""
	for _, set := range fam.setsIn(line) {
		switch {
		case !known(set) || set == found:
		case found != "":
			return ""
		default:
			found = set
		}
	}
	return found
}

// submission matches the names under which the algorithms were submitted to
// NIST, before they had the names families is keyed on.
var submission = regexp.MustCompile(`(?i)kyber|dilithium|sphincs|falcon`)

// setsIn returns the names line may have for sets of the family, in order:
// each number that follows the algorithm's name, and each that continues a
// list the first one starts.
func (fam family) setsIn(line string) []string {
	var sets []string
	for _, at := range fam.set.FindAllStringSubmatchIndex(line, -1) {
		groups := make([]string, len(at)/2)
		for i := range groups {
			if at[2*i] >= 0 {
				groups[i] = line[at[2*i]:at[2*i+1]]
			}
		}
		sets = append(sets, fam.prefix+fam.identifier(groups)+fam.suffix)

		// The last group ends the identifier
		rest := line[at[len(at)-1]:]
		for {
			next := listed.FindStringSubmatchIndex(rest)
			if next == nil {
				break
			}
			sets = append(sets, fam.prefix+strings.ToLower(rest[next[2]:next[3]])+fam.suffix)
			rest = rest[next[1]:]
		}
	}
	return sets
}

// listed matches the next identifier of a list, as in "ML-KEM-512/768/1024"
// and "ML-DSA-44, 65 or 87".
var listed = regexp.MustCompile(`(?i)^(?:\s*[/,|&]\s*|\s+)(?:(?:and|or|to)\s+)?([0-9]+[sf]?)`)

// known reports whether the table or the list of names without a strength has
// name, which is how a parameter set is told from another number that follows
// the algorithm's name.
func known(name string) bool {
	if _, ok := levels[name]; ok {
		return true
	}
	_, ok := noLevel[name]
	return ok
}
