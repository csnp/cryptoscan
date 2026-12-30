// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package analyzer

import (
	"strings"
	"testing"
)

// sourceEndings are the endings that mark a source file in a language that
// detectLanguage has no name for. They are listed here as well, so that none
// is lost without a word: a scan would no longer read license_check.vue.
const sourceEndings = `
	.jsx .mts .cts .vue .svelte .astro .coffee .jsp .jspf .asp .aspx .ascx .asmx .ashx .cshtml .vbhtml .razor
	.erb .phtml .ejs .cfm .cfc
	.scala .sc .sbt .groovy .gradle .clj .cljs .cljc
	.hh .inl .ipp .tpp .ixx .cppm .ino .cu .cl .metal .m .mm .asm .s .v .sv .vhd .vhdl
	.dart .zig .nim .cr .d .hx .pas .dpr .f .f90 .f95 .adb .ads .cob .cbl
	.vb .vbs .bas .cls .frm .csx .fs .fsi .fsx .ps1 .psm1 .psd1 .bat .cmd .csh .tcsh .fish .ksh .bats .awk
	.hs .lhs .purs .ml .mli .elm .ex .exs .erl .hrl .lisp .el .scm .rkt .lua .pl .pm .tcl .r .jl
	.pyi .pxd .ipynb .rake .gemspec .gs .gd
	.sql .pls .pks .pkb .sol .vy .move .cairo .tf .hcl .bicep .nix .pp .rego .proto .cmake .mk .bzl`

func TestEveryEndingOfASourceFileIsKnown(t *testing.T) {
	endings := strings.Fields(sourceEndings)
	for _, ext := range endings {
		if got := Analyze("/license_check" + ext).FileType; got != FileTypeUnknown {
			t.Errorf("license_check%s is of type %s, want %s", ext, got, FileTypeUnknown)
		}
	}
	if len(endings) != len(sourceExts) {
		t.Errorf("the analyzer knows %d endings, and this test %d", len(sourceExts), len(endings))
	}
}

// A source file whose name starts like the name of a document, as
// license_check.go does, was taken for documentation, so a scan left it out.
func TestSourceNamedLikeADocumentIsNotDocumentation(t *testing.T) {
	for name, want := range map[string]FileType{
		"license_check.go":               FileTypeCode,
		"LicenseValidator.java":          FileTypeCode,
		"readme_generator.py":            FileTypeCode,
		"README.rb":                      FileTypeCode,
		"changelog.js":                   FileTypeCode,
		"changelog-parser.mjs":           FileTypeCode,
		"contributing.tsx":               FileTypeCode,
		"licenses.cs":                    FileTypeCode,
		"license.kt":                     FileTypeCode,
		"license.h":                      FileTypeCode,
		"LICENSE.CPP":                    FileTypeCode,
		"license-headers.sh":             FileTypeCode,
		"license_test.go":                FileTypeTest,
		"src/test/LicenseValidator.java": FileTypeTest,

		// The analyzer has no name for the language of these, as for that of
		// check.scala.
		"check.scala":        FileTypeUnknown,
		"LicenseCheck.scala": FileTypeUnknown,
		"LicenseView.jsx":    FileTypeUnknown,
		"license.sql":        FileTypeUnknown,
		"Readme.ps1":         FileTypeUnknown,
		"README_BUILD.PS1":   FileTypeUnknown,
		"licenses.lua":       FileTypeUnknown,
		"readme.ipynb":       FileTypeUnknown,
		"license-check.sbt":  FileTypeUnknown,
		"license_core.vhd":   FileTypeUnknown,
		"LicenseForm.cls":    FileTypeUnknown,
		"license.ejs":        FileTypeUnknown,
		"licenses.hcl":       FileTypeUnknown,

		// The template of a page holds code. That of a document is a document,
		// and Handlebars, Pug and Twig files are markup.
		"license.html.erb":          FileTypeUnknown,
		"LicenseList.ejs":           FileTypeUnknown,
		"license.md.rb":             FileTypeCode,
		"README.md.ejs":             FileTypeDocumentation,
		"CHANGELOG.MD.ERB":          FileTypeDocumentation,
		"contributing.markdown.ejs": FileTypeDocumentation,
		"readme.rst.erb":            FileTypeDocumentation,
		"LICENSE.txt.erb":           FileTypeDocumentation,
		"README.hbs":                FileTypeDocumentation,
		"README.pug":                FileTypeDocumentation,
		"LICENSE.twig":              FileTypeDocumentation,
		"README.md.j2":              FileTypeDocumentation,
		"guide.md.erb":              FileTypeUnknown, // its name starts like no document's

		// A program without an ending is known by the small letter its name
		// starts with, and by more than the word alone.
		"license-checker": FileTypeUnknown,
		"licensectl":      FileTypeUnknown,
		"readme_gen":      FileTypeUnknown,
		"changelog":       FileTypeDocumentation,
		"contributing":    FileTypeDocumentation,
		"license":         FileTypeDocumentation,
		"licenses":        FileTypeDocumentation,
		"readme":          FileTypeDocumentation,
		"Licenses":        FileTypeDocumentation,
		"LICENSE_list":    FileTypeDocumentation,

		"README":              FileTypeDocumentation,
		"README.md":           FileTypeDocumentation,
		"readme.html":         FileTypeDocumentation,
		"README.fr":           FileTypeDocumentation,
		"README.go.txt":       FileTypeDocumentation,
		"LICENSE":             FileTypeDocumentation,
		"LICENSE.txt":         FileTypeDocumentation,
		"LICENSE-MIT":         FileTypeDocumentation,
		"LICENSE.apache":      FileTypeDocumentation,
		"licenses.json":       FileTypeDocumentation,
		"license.xml":         FileTypeDocumentation,
		"CHANGELOG":           FileTypeDocumentation,
		"changelog.yaml":      FileTypeDocumentation,
		"CONTRIBUTING":        FileTypeDocumentation,
		"docs/license.go":     FileTypeDocumentation, // for its directory
		"sub/wiki/readme.py":  FileTypeDocumentation,
		"license/validate.go": FileTypeCode,
	} {
		if got := Analyze("/" + name).FileType; got != want {
			t.Errorf("%s is of type %s, want %s", name, got, want)
		}
	}
	// README.md is documentation for its ending, before its name counts.
	if isSource("readme.md", LangMarkdown) {
		t.Error("Markdown is taken for a programming language")
	}
}
