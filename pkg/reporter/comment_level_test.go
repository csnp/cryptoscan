// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// jsonFinding is what the JSON report says about one finding.
type jsonFinding struct {
	Algorithm     string         `json:"algorithm"`
	ParameterSet  string         `json:"parameterSet"`
	Match         string         `json:"match"`
	SecurityLevel map[string]int `json:"securityLevel"`
}

func jsonFindings(t *testing.T, results *scanner.Results) []jsonFinding {
	t.Helper()
	out, err := NewJSONReporter(true).Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Findings []jsonFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("the JSON report does not parse: %v", err)
	}
	return report.Findings
}

// A comment can name what the code should use, or must not use, so it gives a
// finding no parameter set and no level. The code on the line still does,
// before and after a comment, and when a string holds a comment marker.
func TestNoLevelIsReadFromAComment(t *testing.T) {
	none := strengthOf{}
	category := func(set string, classical *int, level int) strengthOf {
		return strengthOf{&set, classical, &level}
	}
	for _, tc := range []struct {
		name, file, line, family, component string
		want                                strengthOf
	}{
		{"Kyber with the next ML-KEM in a comment", "a.py",
			`kem = oqs.KeyEncapsulation("Kyber512")  # later ML-KEM-1024`, "ML-KEM", "ML-KEM", none},
		{"Dilithium with the next ML-DSA in a comment", "a.py",
			`sig = oqs.Signature("Dilithium2")  # later ML-DSA-87`, "ML-DSA", "ML-DSA", none},
		{"ECB with another cipher in a comment", "A.java",
			`Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); // legacy, not AES-256`, "AES-ECB", "AES-ECB", none},
		{"a key length a comment rules out", "a.py",
			`cipher = AES.new(key, AES.MODE_GCM)  # AES-128 is not allowed`, "AES", "AES", none},
		{"a comment with no space before it", "a.py",
			`cipher = AES.new(key, AES.MODE_GCM)# AES-128 is not allowed`, "AES", "AES", none},
		{"the only name on the line is in a comment", "a.py",
			`kem = new_kem(name)  # key for ML-KEM-1024`, "ML-KEM", "", none},
		{"a block comment before the end of the line", "a.js",
			`const c = open(AES, /* not AES-128 */ key);`, "AES", "AES", none},
		{"a string that ends in a backslash", "A.java",
			`Cipher c = open("C:\\", "AES/ECB/PKCS5Padding"); // not AES-256`, "AES-ECB", "AES-ECB", none},
		{"an apostrophe in the code and one in the comment", "a.rs",
			`fn seal(key: &'static Aes) { ecb(AES, key) } // don't use AES-128`, "AES", "AES", none},
		{"a language the scanner does not know", "crypto.conf",
			`cipher = AES  # AES-128 is not allowed`, "AES", "AES", none},
		{"Kyber beside ML-KEM in the code", "a.py",
			`kem = oqs.KeyEncapsulation("Kyber512" if old else "ML-KEM-1024")`, "ML-KEM", "ML-KEM", none},

		{"the comment rules out another set", "a.py",
			`kem = oqs.KeyEncapsulation("ML-KEM-1024")  # not ML-KEM-512`, "ML-KEM", "ML-KEM-1024", category("1024", nil, 5)},
		{"the comment names what was there before", "a.py",
			`kem = oqs.KeyEncapsulation("ML-KEM-1024")  # was Kyber, now ML-KEM`, "ML-KEM", "ML-KEM-1024", category("1024", nil, 5)},
		{"a definition in Objective-C", "a.m",
			`#define KEM_ALG "ML-KEM-768"`, "ML-KEM", "ML-KEM-768", category("768", nil, 3)},
		{"a definition in assembly", "a.S",
			`#define KEM_ALG "ML-KEM-768"`, "ML-KEM", "ML-KEM-768", category("768", nil, 3)},
		{"a division in a Python stub", "a.pyi",
			`x = n // 2; alg = 'ML-KEM-768'`, "ML-KEM", "ML-KEM-768", category("768", nil, 3)},
		{"a division in Sage", "a.sage",
			`x = n // 2; alg = 'ML-KEM-768'`, "ML-KEM", "ML-KEM-768", category("768", nil, 3)},
		{"a number sign in a string", "a.py",
			`kem = pick("slot # 1", "ML-KEM-1024")`, "ML-KEM", "ML-KEM-1024", category("1024", nil, 5)},
		{"slashes in a string", "a.js",
			`const kem = connect("https://kms.example/", "ML-KEM-1024");`, "ML-KEM", "ML-KEM-1024", category("1024", nil, 5)},
		{"code after a block comment", "a.js",
			`/* was AES-128 */ const c = crypto.createCipheriv('aes-256-cbc', key, iv);`, "AES", "AES-256", category("256", ptr(256), 5)},
		{"a number sign inside a configuration value", "crypto.conf",
			`cipher = slot#1:AES-256-CBC`, "AES", "AES-256", category("256", ptr(256), 5)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := scanLines(t, map[string]string{tc.file: tc.line + "\n"})
			got := cbomStrengths(t, results)
			if tc.component != "" {
				s, ok := got[tc.component]
				if !ok {
					t.Errorf("the CBOM has no component %s, only %v", tc.component, got)
				} else if s.String() != tc.want.String() {
					t.Errorf("%s: %s, want %s", tc.component, s, tc.want)
				}
			}
			for name, s := range got {
				if name != tc.component && (s.category != nil || s.set != nil) {
					t.Errorf("the CBOM has a component %s with %s", name, s)
				}
			}
			wantSet := ""
			if tc.want.set != nil {
				wantSet = tc.component
			}
			seen := 0
			for _, f := range jsonFindings(t, results) {
				if f.Algorithm != tc.family {
					continue
				}
				seen++
				level, ok := f.SecurityLevel["nistQuantumLevel"]
				if f.ParameterSet != wantSet || ok != (tc.want.category != nil) || ok && level != *tc.want.category {
					t.Errorf("the JSON finding %q has parameter set %q and level %d (present %v), want %q and %s",
						f.Match, f.ParameterSet, level, ok, wantSet, tc.want)
				}
			}
			if tc.component != "" && seen == 0 {
				t.Errorf("the JSON report has no %s finding", tc.family)
			}
		})
	}
}

// ECB has the values of the AES key length it is used with, in the CBOM and
// in the JSON report.
func TestECBHasTheLevelOfItsKeyLength(t *testing.T) {
	results := scanLines(t, map[string]string{"a.py": "cipher = \"AES-ECB-128\"\n"})
	want := strengthOf{ptr("128"), ptr(128), ptr(1)}
	if s, ok := cbomStrengths(t, results)["AES-128-ECB"]; !ok || s.String() != want.String() {
		t.Errorf("AES-128-ECB in the CBOM: found %v, %s, want %s", ok, s, want)
	}
	seen := 0
	for _, f := range jsonFindings(t, results) {
		if f.Algorithm != "AES-ECB" {
			continue
		}
		seen++
		if f.ParameterSet != "AES-128-ECB" || f.SecurityLevel["classicalBits"] != 128 || f.SecurityLevel["nistQuantumLevel"] != 1 {
			t.Errorf("the JSON finding has parameter set %q and level %v", f.ParameterSet, f.SecurityLevel)
		}
	}
	if seen != 1 {
		t.Errorf("the JSON report has %d AES-ECB findings, want 1", seen)
	}
}

// SARIF carries the parameter set of a finding, as the JSON report does, and
// leaves it out when the line names none.
func TestSARIFCarriesTheParameterSet(t *testing.T) {
	results := scanLines(t, map[string]string{
		"named.py":   "kem = oqs.KeyEncapsulation(\"ML-KEM-1024\")\n",
		"unnamed.py": "kem = oqs.KeyEncapsulation(\"Kyber512\")  # later ML-KEM-1024\n",
	})
	out, err := NewSARIFReporter().Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
				Locations  []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"named.py": "ML-KEM-1024", "unnamed.py": nil}
	seen := map[string]bool{}
	for _, r := range log.Runs[0].Results {
		if r.Properties["algorithm"] != "ML-KEM" {
			continue
		}
		file := filepath.Base(r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		seen[file] = true
		if got := r.Properties["parameterSet"]; got != want[file] {
			t.Errorf("%s: parameterSet is %v, want %v", file, got, want[file])
		}
	}
	if len(seen) != len(want) {
		t.Errorf("SARIF has ML-KEM results for %v, want both files", seen)
	}
}
