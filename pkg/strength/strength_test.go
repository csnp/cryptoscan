// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package strength_test

import (
	"testing"

	"github.com/csnp/cryptoscan/pkg/strength"
	"github.com/csnp/cryptoscan/pkg/types"
)

// The parameter set is read in the spellings source code uses, and only when
// the line names exactly one.
func TestParameterSetIsReadFromTheLine(t *testing.T) {
	tests := []struct {
		algorithm, match, line, want string
	}{
		{"ML-KEM", "ML-KEM-1024", `kem = "ML-KEM-1024"`, "ML-KEM-1024"},
		{"ML-KEM", "ml_kem_512", `use ml_kem_512::PublicKey;`, "ML-KEM-512"},
		{"ML-KEM", "MLKEM768", `x := MLKEM768`, "ML-KEM-768"},
		{"ML-KEM", "mlkem", `key, err := mlkem.GenerateKey768()`, "ML-KEM-768"},
		{"ML-KEM", "mlkem", `from circl.kem.mlkem import mlkem768`, "ML-KEM-768"},
		{"ML-DSA", "ML-DSA-44", `sig = oqs.Signature("ML-DSA-44")`, "ML-DSA-44"},
		{"ML-DSA", "ml_dsa_87", `EVP_PKEY_ML_DSA_87, ml_dsa_87`, "ML-DSA-87"},
		{"SLH-DSA", "SLH-DSA", `"SLH-DSA-SHA2-128s"`, "SLH-DSA-SHA2-128s"},
		{"SLH-DSA", "SLH_DSA", `SLH_DSA_SHAKE_192F`, "SLH-DSA-SHAKE-192f"},
		{"SLH-DSA", "SLH_DSA", `SLH_DSA_PURE_SHA2_256F`, "SLH-DSA-SHA2-256f"},
		{"SLH-DSA", "SLH-DSA", `SLH-DSA-128f`, "SLH-DSA-128f"},
		{"FN-DSA", "FN-DSA-512", `alg: FN-DSA-512`, "FN-DSA-512"},
		{"AES", "AES-256-CBC", `cipher = "AES-256-CBC"`, "AES-256"},
		{"AES", "aes128", `aes128`, "AES-128"},
		{"AES", "AES_CBC_192", `AES_CBC_192`, "AES-192"},
		{"AES-GCM", "AES-256-GCM", `suite = "AES-256-GCM"`, "AES-256-GCM"},
		{"AES-GCM", "TLS_AES_128_GCM", `TLS_AES_128_GCM_SHA256`, "AES-128-GCM"},

		// No set on the line
		{"ML-KEM", "ML-KEM", `// the session uses ML-KEM`, ""},
		{"AES", "AES", `AES.new(key, AES.MODE_CTR)`, ""},
		{"AES-GCM", "AES/GCM", `Cipher.getInstance("AES/GCM/NoPadding")`, ""},

		// A number that is not a set of the algorithm
		{"ML-KEM", "ML-KEM", `ML-KEM-640`, ""},
		{"AES", "AES", `AES-CCM-16-64-128`, ""},
		{"SLH-DSA", "SLH_DSA", `SLH_DSA_SHA2_256`, ""},
		{"RSA", "RSA", `RSA-4096`, ""},

		// More than one set: the finding does not say which is used
		{"ML-KEM", "ML-KEM-512", `allow = ["ML-KEM-512", "ML-KEM-1024"]`, ""},
		{"ML-KEM", "ML-KEM-512", `ML-KEM-512/768/1024 key exchange`, ""},
		{"ML-DSA", "ML-DSA-44", `keys: ML-DSA-44, 65 or 87`, ""},
		{"AES", "AES-128", `key sizes: AES-128/192/256`, ""},
		{"AES", "AES-128", `key: AES-128 or 256`, ""},
		{"AES-GCM", "AES-128", `key: TLS_AES_128_GCM, AES-256-GCM`, ""},
		{"SLH-DSA", "SLH-DSA", `SLH-DSA-SHA2-128s/192s`, ""},
		{"SLH-DSA", "SLH-DSA", `SLH-DSA-128s, 128f`, ""},

		// The same set twice is one set, and a number that is not a set does
		// not make it two
		{"AES", "aes_256", `aes_256 = "AES-256-CBC"`, "AES-256"},
		{"AES", "AES-256", `key: AES-256, 12 byte nonce`, "AES-256"},
		{"SLH-DSA", "SLH_DSA", `SLH_DSA_SHA2_256_PREHASH_SHA2_128S`, ""},

		// What follows the last s or f must not be a letter or a digit
		{"SLH-DSA", "SLH-DSA", `SLH-DSA-SHA2-256-signature`, ""},
		{"SLH-DSA", "SLH-DSA", `SLH-DSA-SHA2-256fast`, ""},
		{"SLH-DSA", "SLH-DSA", `SLH-DSA-SHA2-256s-signature`, "SLH-DSA-SHA2-256s"},

		// The names of the submissions are not sets of the standards
		{"ML-KEM", "Kyber768", `kem = "Kyber768"`, ""},
		{"ML-KEM", "Kyber768", `kem = "Kyber768"  # later ML-KEM-1024`, ""},
		{"ML-DSA", "Dilithium3", `sig = "Dilithium3"  # later ML-DSA-65`, ""},
		{"ML-KEM", `f("Kyber768", "ML-KEM`, `f("Kyber768", "ML-KEM-1024")`, ""},
		{"FN-DSA", "falcon512", `import falcon512`, ""},
	}
	for _, tt := range tests {
		if got := strength.ParameterSet(tt.algorithm, tt.match, tt.line); got != tt.want {
			t.Errorf("ParameterSet(%q, %q, %q) = %q, want %q", tt.algorithm, tt.match, tt.line, got, tt.want)
		}
	}
}

func TestNameAndIdentifier(t *testing.T) {
	tests := []struct {
		finding          types.Finding
		name, identifier string
	}{
		{types.Finding{Algorithm: "ML-KEM", ParameterSet: "ML-KEM-1024"}, "ML-KEM-1024", "1024"},
		{types.Finding{Algorithm: "SLH-DSA", ParameterSet: "SLH-DSA-SHA2-128s"}, "SLH-DSA-SHA2-128s", "SHA2-128s"},
		{types.Finding{Algorithm: "AES-GCM", ParameterSet: "AES-256-GCM"}, "AES-256-GCM", "256"},
		{types.Finding{Algorithm: "RSA", KeySize: 2048}, "RSA-2048", "2048"},
		{types.Finding{Algorithm: "RSA"}, "RSA", ""},
		{types.Finding{KeySize: 2048}, "", ""},
	}
	for _, tt := range tests {
		if got := strength.Name(&tt.finding); got != tt.name {
			t.Errorf("Name(%s %s %d) = %q, want %q", tt.finding.Algorithm, tt.finding.ParameterSet, tt.finding.KeySize, got, tt.name)
		}
		if got := strength.Identifier(&tt.finding); got != tt.identifier {
			t.Errorf("Identifier(%s %s %d) = %q, want %q", tt.finding.Algorithm, tt.finding.ParameterSet, tt.finding.KeySize, got, tt.identifier)
		}
	}
}
