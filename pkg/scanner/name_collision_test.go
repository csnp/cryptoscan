// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

// scanProject writes files under a new directory and scans it with every
// kind of finding included.
func scanProject(t *testing.T, files map[string]string) *Results {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	results, err := New(Config{
		Target:             root,
		MinSeverity:        SeverityInfo,
		IncludeImports:     true,
		IncludeQuantumSafe: true,
	}).Scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if results.FilesScanned != len(files) {
		t.Fatalf("the scan read %d files of %d", results.FilesScanned, len(files))
	}
	return results
}

// countAlgorithm returns how many findings name algorithm.
func countAlgorithm(results *Results, algorithm string) int {
	n := 0
	for _, f := range results.Findings {
		if f.Algorithm == algorithm {
			n++
		}
	}
	return n
}

// A project that uses software named Falcon, Kyber or LMS and none of the
// post-quantum algorithms of those names gets no finding for them, from its
// source or from its manifests. Each project also holds an RSA key generation
// call, which must be found: it shows that the files were searched.
func TestSharedNameProjectsGetNoFinding(t *testing.T) {
	const rsaKey = "from cryptography.hazmat.primitives.asymmetric import rsa\n" +
		"signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"

	for _, tc := range []struct {
		name, algorithm string
		files           map[string]string
	}{
		{"Falcon web framework", "FN-DSA", map[string]string{
			"requirements.txt": "falcon==3.1\ngunicorn==21.2.0\n",
			"app/main.py": `import falcon
import falcon.asgi
from falcon import App

class Health:
    def on_get(self, req, resp):
        resp.status = falcon.HTTP_200

app = falcon.API()
app = falcon.App()
app.add_route("/health", Health())
`,
			"web/package.json": `{"name": "web", "dependencies": {"falcon": "^1.4.0"}}` + "\n",
			"web/index.js":     "const falcon = require('falcon');\nfalcon.start();\n",
			"service/go.mod":   "module example.com/service\n\ngo 1.21\n\nrequire github.com/fiatjaf/falcon v0.1.0\n",
			"service/main.go":  "package main\n\nimport \"github.com/fiatjaf/falcon\"\n\nfunc main() { falcon.Run() }\n",
			"keys.py":          rsaKey,
		}},
		{"Kyber elliptic-curve library", "ML-KEM", map[string]string{
			"go.mod": "module example.com/vrf\n\ngo 1.21\n\nrequire go.dedis.ch/kyber/v3 v3.1.0\n",
			"vrf.go": `package vrf

import (
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/group/edwards25519"
)

type prover struct {
	secret kyber.Scalar
	public kyber.Point
}

func newSuite() *edwards25519.SuiteEd25519 { return edwards25519.NewBlakeSHA256Ed25519() }
`,
			"keys.py": rsaKey,
		}},
		{"learning management system", "LMS", map[string]string{
			"courses.py": `from lms.djangoapps.courseware import views

LMS = "Learning Management System"

def enroll(student, course):
    lms = connect("https://school.example/lms/api")
    return lms.enroll(student, course)
`,
			"keys.py": rsaKey,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := scanProject(t, tc.files)
			if countAlgorithm(results, "RSA") == 0 {
				t.Fatal("the RSA key in the project was not found, so the scan proves nothing")
			}
			for _, f := range results.Findings {
				if f.Algorithm == tc.algorithm {
					t.Errorf("%s:%d %q is reported as %s", filepath.Base(f.File), f.Line, f.Match, tc.algorithm)
				}
			}
			if got := results.MigrationScore.SafeCount; got != 0 {
				t.Errorf("the readiness score counts %d findings as quantum-safe, want 0", got)
			}
		})
	}
}

// Code that signs with Falcon is reported, in each language and with each
// library, on the line that names it.
func TestFalconSignatureCodeIsReported(t *testing.T) {
	results := scanProject(t, map[string]string{
		"sign.c":    "#include <oqs/oqs.h>\n\nOQS_SIG *signer(void) { return OQS_SIG_new(OQS_SIG_alg_falcon_512); }\n",
		"oqs.py":    "import oqs\n\nsigner = oqs.Signature(\"Falcon-1024\")\n",
		"clean.py":  "from pqcrypto.sign.falcon_512 import generate_keypair, sign\n\npublic, secret = generate_keypair()\n",
		"Sign.java": "class Sign {\n  Object kpg = KeyPairGenerator.getInstance(\"Falcon\", \"BCPQC\");\n}\n",
		"sign.rs":   "use fn_dsa::{SigningKeyStandard, SigningKey};\n",
	})
	want := map[string]int{"sign.c": 3, "oqs.py": 3, "clean.py": 1, "Sign.java": 2, "sign.rs": 1}
	got := map[string]int{}
	for _, f := range results.Findings {
		if f.Algorithm == "FN-DSA" {
			got[filepath.Base(f.File)] = f.Line
		}
	}
	for file, line := range want {
		if got[file] != line {
			t.Errorf("%s: FN-DSA is reported on line %d, want line %d (0 means not at all)", file, got[file], line)
		}
	}
}

// A file that brings in a library whose only subject is the algorithm is
// reported by a scan, although the algorithm shares its name.
func TestSharedNameLibrariesAreReported(t *testing.T) {
	want := map[string]string{
		"padded.js":   "FN-DSA",
		"sign.go":     "FN-DSA",
		"sign.py":     "FN-DSA",
		"falcon.c":    "FN-DSA",
		"release.yml": "FN-DSA",
		"kem.go":      "ML-KEM",
		"kem.py":      "ML-KEM",
		"kyber.c":     "ML-KEM",
		"Kem.java":    "ML-KEM",
		"tls.yml":     "ML-KEM",
		"build.sh":    "ML-KEM",
		"lms.c":       "LMS",
		"boot.yml":    "LMS",
		"heights.py":  "LMS",
	}
	results := scanProject(t, map[string]string{
		"padded.js":   "import { falcon512padded } from '@noble/post-quantum/falcon.js';\nconst keys = falcon512padded.keygen(seed);\nconst sig = falcon512padded.sign(msg, keys.secretKey);\n",
		"sign.go":     "package sign\n\nimport \"github.com/algorand/falcon\"\n",
		"sign.py":     "from falcon import SecretKey, PublicKey\n",
		"falcon.c":    "#include <wolfssl/wolfcrypt/falcon.h>\n",
		"release.yml": "signature_algorithm: falcon\n",
		"kem.go":      "package kem\n\nimport \"github.com/symbolicsoft/kyber-k2so\"\n",
		"kem.py":      "from kyber import Kyber\n",
		"kyber.c":     "#include <wolfssl/wolfcrypt/kyber.h>\n",
		"Kem.java":    "import org.bouncycastle.pqc.jcajce.provider.kyber.BCKyberPublicKey;\n",
		"tls.yml":     "kem: kyber\n",
		"build.sh":    "./configure --enable-kyber\n",
		"lms.c":       "#include <wolfssl/wolfcrypt/lms.h>\n",
		"boot.yml":    "firmware_signature: LMS\n",
		"heights.py":  "scheme = \"LMS-H5\"\n",
	})
	got := map[string]map[string]bool{}
	for _, f := range results.Findings {
		name := filepath.Base(f.File)
		if got[name] == nil {
			got[name] = map[string]bool{}
		}
		got[name][f.Algorithm] = true
	}
	for file, algorithm := range want {
		if !got[file][algorithm] {
			t.Errorf("%s: %s is not reported, only %v", file, algorithm, got[file])
		}
	}
}
