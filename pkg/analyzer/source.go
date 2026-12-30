// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package analyzer

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// sourceExts are the endings of source files in languages that detectLanguage
// has no name for.
var sourceExts = map[string]bool{
	// Web
	".jsx": true, ".mts": true, ".cts": true, ".vue": true, ".svelte": true, ".astro": true,
	".coffee": true, ".jsp": true, ".jspf": true, ".asp": true, ".aspx": true, ".ascx": true, ".asmx": true, ".ashx": true,
	".cshtml": true, ".vbhtml": true, ".razor": true, ".erb": true, ".phtml": true, ".ejs": true, ".cfm": true, ".cfc": true,
	// Java virtual machine
	".scala": true, ".sc": true, ".sbt": true, ".groovy": true, ".gradle": true,
	".clj": true, ".cljs": true, ".cljc": true,
	// C family, assembly, hardware and other compiled languages
	".hh": true, ".inl": true, ".ipp": true, ".tpp": true, ".ixx": true, ".cppm": true, ".ino": true,
	".cu": true, ".cl": true, ".metal": true, ".m": true, ".mm": true, ".asm": true, ".s": true,
	".v": true, ".sv": true, ".vhd": true, ".vhdl": true,
	".dart": true, ".zig": true, ".nim": true, ".cr": true, ".d": true, ".hx": true, ".pas": true, ".dpr": true,
	".f": true, ".f90": true, ".f95": true, ".adb": true, ".ads": true, ".cob": true, ".cbl": true,
	// .NET, Windows and shell scripts
	".vb": true, ".vbs": true, ".bas": true, ".cls": true, ".frm": true, ".csx": true,
	".fs": true, ".fsi": true, ".fsx": true, ".ps1": true, ".psm1": true, ".psd1": true,
	".bat": true, ".cmd": true, ".csh": true, ".tcsh": true, ".fish": true, ".ksh": true, ".bats": true, ".awk": true,
	// Functional and scripting languages
	".hs": true, ".lhs": true, ".purs": true, ".ml": true, ".mli": true, ".elm": true, ".ex": true, ".exs": true,
	".erl": true, ".hrl": true, ".lisp": true, ".el": true, ".scm": true, ".rkt": true,
	".lua": true, ".pl": true, ".pm": true, ".tcl": true, ".r": true, ".jl": true,
	".pyi": true, ".pxd": true, ".ipynb": true, ".rake": true, ".gemspec": true, ".gs": true, ".gd": true,
	// Databases, contracts, interfaces, infrastructure and build scripts
	".sql": true, ".pls": true, ".pks": true, ".pkb": true, ".sol": true, ".vy": true, ".move": true, ".cairo": true,
	".proto": true, ".tf": true, ".hcl": true, ".bicep": true, ".nix": true, ".pp": true, ".rego": true,
	".cmake": true, ".mk": true, ".bzl": true,
}

// isSource reports whether a file is in a programming language, given its name
// in lower case and what detectLanguage made of it. Markup and data, such as
// HTML and JSON, are in none, and neither is README.md.ejs: the file made from
// it is a document.
func isSource(name string, lang Language) bool {
	switch lang {
	case LangUnknown:
		ext := filepath.Ext(name)
		if ext == ".erb" || ext == ".ejs" {
			switch filepath.Ext(strings.TrimSuffix(name, ext)) {
			case ".md", ".markdown", ".rst", ".txt":
				return false
			}
		}
		return sourceExts[ext]
	case LangYAML, LangJSON, LangTOML, LangXML, LangMarkdown:
		return false
	}
	return true
}

// isCommand reports whether a name that starts like that of a document is the
// name of a program without an ending, as license-checker is. A document has
// the word alone for a name, as readme and licenses do, or one that starts with
// a capital letter, as LICENSE-MIT does.
func isCommand(name string) bool {
	switch name {
	case "readme", "changelog", "contributing", "license", "licenses":
		return false
	}
	first, _ := utf8.DecodeRuneInString(name)
	return filepath.Ext(name) == "" && unicode.IsLower(first)
}
