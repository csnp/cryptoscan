// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import "testing"

// A comment can be the only place that says how many bits a key has: the code
// gives the size in bytes, in hexadecimal or in a variable. Such a key is
// reported with its size, as a critical finding, and is not withheld as text.
func TestAKeySizeStatedInACommentIsReported(t *testing.T) {
	for file, line := range map[string]string{
		"bytes.py":    `KEYSIZE = 128  # bytes, RSA 1024 bits`,
		"hex.c":       `int keysize = 0x400; /* 1024 */`,
		"variable.py": `key = RSA.generate(keysize)  # 1024`,
	} {
		t.Run(file, func(t *testing.T) {
			results := scanProject(t, map[string]string{file: line + "\n"})
			found := false
			for _, f := range results.Findings {
				if f.Algorithm == "RSA" && f.KeySize == 1024 && f.Severity == SeverityCritical {
					found = true
				}
			}
			if !found {
				t.Errorf("%q is not reported as RSA with a 1024-bit key: %d findings, %d withheld",
					line, len(results.Findings), results.Summary.NarrativeSuppressed)
			}
		})
	}
}
