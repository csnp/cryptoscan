// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/scanner"
)

// strengthOf is what a report says about the strength of one algorithm. A
// field is nil when the report leaves it out.
type strengthOf struct {
	set       *string
	classical *int
	category  *int
}

func (s strengthOf) String() string {
	show := func(v *int) string {
		if v == nil {
			return "absent"
		}
		return fmt.Sprint(*v)
	}
	set := "absent"
	if s.set != nil {
		set = *s.set
	}
	return fmt.Sprintf("parameter set %s, classical %s, category %s", set, show(s.classical), show(s.category))
}

// scanLines scans one file per entry of files, with the findings the cbom
// command includes.
func scanLines(t *testing.T, files map[string]string) *scanner.Results {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	results, err := scanner.New(scanner.Config{
		Target:             root,
		MinSeverity:        scanner.SeverityInfo,
		IncludeQuantumSafe: true,
	}).Scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	results.ScanTarget = root
	return results
}

// cbomStrengths returns what the CBOM of results says about each algorithm
// component, by component name.
func cbomStrengths(t *testing.T, results *scanner.Results) map[string]strengthOf {
	t.Helper()
	out, err := NewCBOMReporter().Generate(results)
	if err != nil {
		t.Fatalf("generate CBOM: %v", err)
	}
	var bom struct {
		Components []struct {
			Name             string `json:"name"`
			CryptoProperties struct {
				AlgorithmProperties *struct {
					Set       *string `json:"parameterSetIdentifier"`
					Classical *int    `json:"classicalSecurityLevel"`
					Category  *int    `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatalf("CBOM is not valid JSON: %v", err)
	}
	strengths := map[string]strengthOf{}
	for _, c := range bom.Components {
		if p := c.CryptoProperties.AlgorithmProperties; p != nil {
			strengths[c.Name] = strengthOf{set: p.Set, classical: p.Classical, category: p.Category}
		}
	}
	return strengths
}

func ptr[T any](v T) *T { return &v }

// A CBOM has a component for each parameter set or key length the source
// names, with the values the standard gives that set. FIPS 203, 204 and 205
// put each set of ML-KEM, ML-DSA and SLH-DSA in a security category and give
// no number of classical bits. Every set was merged into one component of its
// family, with category 1 whatever the set was, and AES was written with 256
// classical bits whatever its key length was.
func TestCBOMLevelIsThatOfTheParameterSet(t *testing.T) {
	results := scanLines(t, map[string]string{
		"kem.py": `import oqs
small = oqs.KeyEncapsulation("ML-KEM-512")
medium = oqs.KeyEncapsulation("ML-KEM-768")
large = oqs.KeyEncapsulation("ML-KEM-1024")
`,
		"sign.py": `import oqs
small = oqs.Signature("ML-DSA-44")
medium = oqs.Signature("ML-DSA-65")
large = oqs.Signature("ML-DSA-87")
`,
		"stateless.py": `import oqs
a = oqs.Signature("SLH-DSA-SHA2-128s")
b = oqs.Signature("SLH-DSA-SHAKE-192f")
c = oqs.Signature("SLH-DSA-SHA2-256f")
d = oqs.Signature("SLH-DSA-128f")
`,
		"cipher.js": `const crypto = require('crypto');
const a = crypto.createCipheriv('aes-128-gcm', key, iv);
const b = crypto.createCipheriv('aes-192-cbc', key, iv);
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
`,
	})
	got := cbomStrengths(t, results)
	for name, want := range map[string]strengthOf{
		"ML-KEM-512":         {ptr("512"), nil, ptr(1)},
		"ML-KEM-768":         {ptr("768"), nil, ptr(3)},
		"ML-KEM-1024":        {ptr("1024"), nil, ptr(5)},
		"ML-DSA-44":          {ptr("44"), nil, ptr(2)},
		"ML-DSA-65":          {ptr("65"), nil, ptr(3)},
		"ML-DSA-87":          {ptr("87"), nil, ptr(5)},
		"SLH-DSA-SHA2-128s":  {ptr("SHA2-128s"), nil, ptr(1)},
		"SLH-DSA-SHAKE-192f": {ptr("SHAKE-192f"), nil, ptr(3)},
		"SLH-DSA-SHA2-256f":  {ptr("SHA2-256f"), nil, ptr(5)},
		"SLH-DSA-128f":       {ptr("128f"), nil, ptr(1)},
		"AES-128":            {ptr("128"), ptr(128), ptr(1)},
		"AES-192":            {ptr("192"), ptr(192), ptr(3)},
		"AES-256":            {ptr("256"), ptr(256), ptr(5)},
	} {
		s, ok := got[name]
		if !ok {
			t.Errorf("the CBOM has no component %s", name)
			continue
		}
		if s.String() != want.String() {
			t.Errorf("%s: %s, want %s", name, s, want)
		}
	}
	for _, family := range []string{"ML-KEM", "ML-DSA", "SLH-DSA", "AES"} {
		if s, ok := got[family]; ok {
			t.Errorf("the CBOM has a component %s (%s) although every line names its set", family, s)
		}
	}
}

// When the source names no parameter set or key length, or the algorithm has
// no strength its standard states as one figure, the CBOM gives none. Digits
// in a name are not a strength either: a manifest entry that lists P-256 was
// written with 256 bits.
func TestCBOMLeavesOutUnsupportedLevels(t *testing.T) {
	results := scanLines(t, map[string]string{
		"requirements.txt": "cryptography==42.0.0\nliboqs-python==0.10.0\n",
		"go.mod":           "module example.com/app\n\ngo 1.21\n\nrequire github.com/cloudflare/circl v1.3.7\n",
		"app.py": `from Crypto.Cipher import AES
cipher = AES.new(session_key, AES.MODE_CTR)
kem = new_kem("ML-KEM")
sig = new_signer("ML-DSA")
backup = new_signer("SLH-DSA")
falcon = new_signer("FN-DSA-1024")
old = oqs.KeyEncapsulation("Kyber1024")
stream = ChaCha20Poly1305(session_key)
digest = hashlib.sha512(data)
legacy = hashlib.sha1(data)
shake = hashlib.shake_256(data)
mac = hmac_new("HMAC-SHA512", session_key)
derived = HKDF(master)
stored = bcrypt.hashpw(password, salt)
tree = oqs.StatefulSignature("XMSS-SHA2_10_256")
exchange = "X25519MLKEM768"
`,
	})
	got := cbomStrengths(t, results)
	for _, name := range []string{
		"AES", "ML-KEM", "ML-DSA", "SLH-DSA", "ChaCha20-Poly1305", "SHA-2", "SHA-1", "SHAKE",
		"HMAC-SHA2", "HKDF", "bcrypt", "XMSS", "Hybrid-KEM",
	} {
		s, ok := got[name]
		if !ok {
			t.Errorf("the CBOM has no component %s, so the fixture does not check it", name)
			continue
		}
		if s.set != nil || s.classical != nil || s.category != nil {
			t.Errorf("%s: %s, want all three absent", name, s)
		}
	}
	if s, ok := got["FN-DSA-1024"]; !ok || s.classical != nil || s.category != nil {
		t.Errorf("FN-DSA-1024: found %v, %s, want the set and no level", ok, s)
	}
	lists := 0
	for name, s := range got {
		if !strings.Contains(name, ", ") {
			continue
		}
		lists++
		if s.set != nil || s.classical != nil || s.category != nil {
			t.Errorf("the library entry %q: %s, want all three absent", name, s)
		}
	}
	if lists == 0 {
		t.Error("the manifests gave no library entry, so none was checked")
	}
}

// A large quantum computer breaks RSA, Diffie-Hellman, DSA and elliptic-curve
// algorithms at any key size, so they meet none of the NIST categories.
// CycloneDX has a value for that, 0, which is not the same as leaving the
// field out.
func TestCBOMClassicalPublicKeysAreZero(t *testing.T) {
	results := scanLines(t, map[string]string{
		"keys.py": `import rsa
weak = "RSA-1024"
strong = "RSA-2048"
anysize = rsa.newkeys(bits)
curve = "secp384r1"
exchange = DiffieHellman(group)
`,
		"Sign.java": "class Sign {\n  Object kpg = KeyPairGenerator.getInstance(\"DSA\");\n}\n",
	})
	got := cbomStrengths(t, results)
	for name, want := range map[string]strengthOf{
		"RSA":      {nil, nil, ptr(0)},
		"RSA-1024": {ptr("1024"), ptr(80), ptr(0)},
		"RSA-2048": {ptr("2048"), ptr(112), ptr(0)},
		"ECC":      {nil, nil, ptr(0)},
		"DH":       {nil, nil, ptr(0)},
		"DSA":      {nil, nil, ptr(0)},
	} {
		s, ok := got[name]
		if !ok {
			t.Errorf("the CBOM has no component %s", name)
			continue
		}
		if s.String() != want.String() {
			t.Errorf("%s: %s, want %s", name, s, want)
		}
	}
}

// The JSON report and the CBOM say the same about the strength of every
// algorithm finding. They took it from two functions that disagreed: RSA with
// a 4096-bit key had 152 bits in one and 192 in the other, and AES with no
// size had none in one and 256 in the other.
func TestJSONAndCBOMAgreeOnEveryLevel(t *testing.T) {
	samples := scanCryptoSamples(t)
	named := scanLines(t, map[string]string{
		"requirements.txt": "cryptography==42.0.0\n",
		"all.py": `kem = oqs.KeyEncapsulation("ML-KEM-1024")
sig = oqs.Signature("ML-DSA-87")
backup = oqs.Signature("SLH-DSA-SHAKE-256s")
sized = "AES-256-CBC"
unsized = AES.new(session_key, AES.MODE_CTR)
weak = "RSA-1024"
strong = "RSA-2048"
curve = "secp256r1"
stream = "ChaCha20-Poly1305"
legacy = hashlib.sha1(data)
triple = DES3.new(session_key)  # 3DES
`,
	})

	compared, withLevel := 0, 0
	for _, results := range []*scanner.Results{samples, named} {
		out, err := NewJSONReporter(true).Generate(results)
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Findings []struct {
				Algorithm     string         `json:"algorithm"`
				KeySize       int            `json:"keySize"`
				ParameterSet  string         `json:"parameterSet"`
				Category      string         `json:"category"`
				File          string         `json:"file"`
				Line          int            `json:"line"`
				Match         string         `json:"match"`
				SecurityLevel map[string]int `json:"securityLevel"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("the JSON report does not parse: %v", err)
		}
		inCBOM := algorithmPropertiesByOccurrence(t, results)

		for _, f := range report.Findings {
			if f.Algorithm == "" || categoryToAssetType(f.Category) != "algorithm" {
				continue
			}
			where := fmt.Sprintf("%s:%d %q", filepath.Base(f.File), f.Line, f.Match)
			name := f.Algorithm
			switch {
			case f.ParameterSet != "":
				name = f.ParameterSet
			case f.KeySize > 0:
				name = fmt.Sprintf("%s-%d", f.Algorithm, f.KeySize)
			}
			properties, ok := inCBOM[occurrenceKey(name, relativeLocation(results.ScanTarget, f.File), f.Line, f.Match)]
			if !ok {
				t.Errorf("%s: the CBOM has no component %s for it", where, name)
				continue
			}
			compared++
			for jsonKey, cbomKey := range map[string]string{
				"classicalBits":    "classicalSecurityLevel",
				"nistQuantumLevel": "nistQuantumSecurityLevel",
			} {
				inReport, okReport := f.SecurityLevel[jsonKey]
				value, okCBOM := properties[cbomKey].(float64)
				if okReport != okCBOM || inReport != int(value) {
					t.Errorf("%s (%s): JSON %s is %d (present %v), CBOM %s is %v (present %v)",
						where, name, jsonKey, inReport, okReport, cbomKey, value, okCBOM)
				}
				if okReport {
					withLevel++
				}
			}
			for key := range f.SecurityLevel {
				if key != "classicalBits" && key != "nistQuantumLevel" {
					t.Errorf("%s (%s): the JSON report writes securityLevel.%s, which no standard defines", where, name, key)
				}
			}
		}
	}
	if compared < 50 || withLevel < 20 {
		t.Errorf("compared %d findings, %d values present; the fixture no longer covers the reports", compared, withLevel)
	}
}

func occurrenceKey(component, location string, line int, symbol string) string {
	return fmt.Sprintf("%s at %s:%d %s", component, location, line, symbol)
}

// algorithmPropertiesByOccurrence returns the algorithm properties of the
// CBOM of results, keyed on the component's name and each place it was found.
func algorithmPropertiesByOccurrence(t *testing.T, results *scanner.Results) map[string]map[string]any {
	t.Helper()
	out, err := NewCBOMReporter().Generate(results)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Name             string `json:"name"`
			CryptoProperties struct {
				AlgorithmProperties map[string]any `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
			Evidence struct {
				Occurrences []cbomOccurrence `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatalf("CBOM is not valid JSON: %v", err)
	}
	properties := map[string]map[string]any{}
	for _, c := range bom.Components {
		for _, o := range c.Evidence.Occurrences {
			properties[occurrenceKey(c.Name, o.Location, o.Line, o.Symbol)] = c.CryptoProperties.AlgorithmProperties
		}
	}
	return properties
}
