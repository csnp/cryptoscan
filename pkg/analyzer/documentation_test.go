// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package analyzer

import "testing"

func TestDocumentationDir(t *testing.T) {
	for path, want := range map[string]string{
		"/docs/app.py":        "/docs",
		"/src/Wiki/a/b.js":    "/src/Wiki",
		"/docs/api/wiki/a.md": "/docs",
		"/a/documentation/x":  "/a/documentation",
		"/doc/x":              "/doc",
		"/docs":               "", // a file of that name
		"/api-docs/app.py":    "",
		"/docsy/app.py":       "",
		"/app.py":             "",
		"/":                   "",
	} {
		if got := DocumentationDir(path); got != want {
			t.Errorf("DocumentationDir(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestAnalyzeInDocumentation(t *testing.T) {
	for path, want := range map[string]FileType{
		"/docs/app.py":           FileTypeCode,
		"/docs/Makefile":         FileTypeCode,
		"/docs/app.scala":        FileTypeUnknown,
		"/docs/test_app.py":      FileTypeTest,
		"/docs/build-example":    FileTypeUnknown,
		"/docs/requirements.txt": FileTypeDependency,
		"/docs/server.crt":       FileTypeCertificate,
		"/docs/guide.md":         FileTypeDocumentation,
		"/docs/guide.adoc":       FileTypeDocumentation,
		"/docs/index.html":       FileTypeDocumentation,
		"/docs/openapi.yaml":     FileTypeDocumentation,
		"/docs/INSTALL":          FileTypeDocumentation,
		"/docs/README.md.erb":    FileTypeDocumentation,
		"/guide.md":              FileTypeDocumentation,
		"/app.py":                FileTypeCode,
	} {
		if got := AnalyzeInDocumentation(path).FileType; got != want {
			t.Errorf("%s is of type %s, want %s", path, got, want)
		}
	}
}
