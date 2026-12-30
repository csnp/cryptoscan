// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"testing"
)

// Source code is searched whatever its name starts with: gate passed on a weak
// hash in license_check.py and said nothing about the file.
func TestGateReadsCodeWhoseNameStartsLikeADocument(t *testing.T) {
	const (
		js     = "const h = crypto.createHash('md5').update(x);\n"
		python = "import hashlib\nh = hashlib.md5(b\"a\")\n"
	)
	for name, content := range map[string]string{
		"license_check.py":      python,
		"LICENSE.PY":            python,
		"License.java":          "class License { Object h = MessageDigest.getInstance(\"MD5\"); }\n",
		"license.go":            "package a\n\nvar h = md5.New()\n",
		"licenseKey.ts":         js,
		"readmeGenerator.js":    js,
		"LicenseBanner.jsx":     js,
		"license.vue":           "<script>\n" + js + "</script>\n",
		"changelog.scala":       "val h = MessageDigest.getInstance(\"MD5\")\n",
		"changelog-writer.lua":  "local h = md5.sumhexa(x)\n",
		"contributing_stats.rb": "h = Digest::MD5.hexdigest(x)\n",
		"license.tf":            "locals {\n  h = md5(var.y)\n}\n",
		"license.sql":           "SELECT MD5(x) FROM t;\n",
		"license-checker":       "#!/usr/bin/env python3\n" + python,
		"licensectl":            "#!/usr/bin/env python3\n" + python,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFixtureFile(t, filepath.Join(dir, name), content)
			if got := runCommandWith(t, gateCmd, dir, "--format", "json"); got.code != 1 {
				t.Errorf("gate over %s exited %d, want 1:\n%s", name, got.code, got.stdout)
			}
		})
	}
}

// A document is text about the code, and a release that says it dropped MD5
// does not use it.
func TestGatePassesOnADocumentThatNamesAWeakHash(t *testing.T) {
	const text = "Signatures use SHA-256 in place of MD5, and RSA keys of 1024 bits are refused."
	for name, content := range map[string]string{
		"README":              text + "\n",
		"readme":              text + "\n",
		"Changelog":           text + "\n",
		"CONTRIBUTING":        text + "\n",
		"LICENSE-MIT":         text + "\n",
		"README.md":           text + "\n",
		"readme-fr.rst":       text + "\n",
		"LICENSE.txt":         text + "\n",
		"Changelog.adoc":      text + "\n",
		"README.ENGINE":       text + "\n",
		"README.md.erb":       text + "\n",
		"changelog.yaml":      "releases:\n  1.2.0:\n    changes:\n      - " + text + "\n",
		"license.json":        "{\"text\": \"" + text + "\"}\n",
		"license.xml":         "<text>" + text + "</text>\n",
		"changelog.toml":      "text = \"" + text + "\"\n",
		"CHANGELOG.html":      "<p>" + text + "</p>\n",
		"contributing-en.rtf": text + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFixtureFile(t, filepath.Join(dir, name), content)
			if got := runCommandWith(t, gateCmd, dir, "--format", "json"); got.code != 0 {
				t.Errorf("gate over %s exited %d, want 0:\n%s", name, got.code, got.stdout)
			}
		})
	}
}
