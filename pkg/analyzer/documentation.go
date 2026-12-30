// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package analyzer

import (
	"path/filepath"
	"strings"
)

// documentationDirs are the names, lowercased, of the directories whose files
// are documentation.
var documentationDirs = map[string]bool{
	"docs": true, "doc": true, "documentation": true, "wiki": true,
}

// DocumentationDir returns the outermost documentation directory that the file
// at path is in, or "" when it is in none. path is slash-separated and starts
// with a slash, and so does the result.
func DocumentationDir(path string) string {
	elements := strings.Split(path, "/")
	for i := 1; i < len(elements)-1; i++ {
		if documentationDirs[strings.ToLower(elements[i])] {
			return strings.Join(elements[:i+1], "/")
		}
	}
	return ""
}

// buildFiles are the names, lowercased, of build and deployment scripts that
// have no ending of their own.
var buildFiles = map[string]bool{
	"dockerfile": true, "containerfile": true, "makefile": true, "gnumakefile": true, "bsdmakefile": true,
	"jenkinsfile": true, "vagrantfile": true, "rakefile": true, "justfile": true, "procfile": true,
	"earthfile": true, "tiltfile": true, "snakefile": true, "caddyfile": true, "brewfile": true,
	"podfile": true, "fastfile": true, "appfile": true, "matchfile": true, "dangerfile": true,
	"guardfile": true, "capfile": true, "berksfile": true, "puppetfile": true, "thorfile": true,
	"sconstruct": true, "sconscript": true, "build": true, "workspace": true, "buck": true,
}

// variedBuildFiles are those of buildFiles that often have a word added after a
// dot, as Dockerfile.dev does.
var variedBuildFiles = map[string]bool{
	"dockerfile": true, "containerfile": true, "makefile": true, "jenkinsfile": true,
}

// buildExts are the endings of build scripts that sourceExts does not have.
var buildExts = map[string]bool{
	".dockerfile": true, ".containerfile": true, ".jenkinsfile": true,
	".bazel": true, ".mak": true, ".podspec": true,
}

// settingsExts are the endings of settings files that no page has. YAML, JSON,
// XML and TOML are not among them, since they hold data and examples too.
var settingsExts = map[string]bool{
	".conf": true, ".cnf": true, ".cfg": true, ".ini": true, ".properties": true, ".config": true, ".env": true,
}

// pageExts are endings that make a page or data of a file, whatever comes
// before them, as in Makefile.md and Dockerfile.j2.
var pageExts = map[string]bool{
	".md": true, ".markdown": true, ".mdx": true, ".rst": true, ".txt": true, ".adoc": true, ".asciidoc": true,
	".html": true, ".htm": true, ".xhtml": true, ".css": true, ".svg": true,
	".yaml": true, ".yml": true, ".json": true, ".xml": true, ".toml": true,
	".j2": true, ".tpl": true,
}

// isBuildFile reports whether name, in lower case, is that of a build or
// deployment script.
func isBuildFile(name string) bool {
	ext := filepath.Ext(name)
	if buildFiles[name] || buildExts[ext] {
		return true
	}
	stem, _, _ := strings.Cut(name, ".")
	return variedBuildFiles[stem] && !pageExts[ext]
}

// isProgramOrSettings reports whether a file in a documentation directory is
// something that runs or is configured with, and so no page.
func isProgramOrSettings(ctx *FileContext) bool {
	name := strings.ToLower(ctx.Name)
	return isSource(name, ctx.Language) || isCommand(ctx.Name) || isBuildFile(name) || settingsExts[ctx.Extension]
}

// AnalyzeInDocumentation is Analyze for a scan that reads documentation. A
// source file, a build script and a settings file in a documentation directory
// are of the type they have in any other directory. Every other file there stays
// documentation.
func AnalyzeInDocumentation(path string) *FileContext {
	ctx := Analyze(path)
	if ctx.FileType == FileTypeDocumentation && DocumentationDir(path) != "" && isProgramOrSettings(ctx) {
		ctx.FileType = typeByContent(path, ctx.Name, ctx.Extension, ctx.Language)
	}
	return ctx
}
