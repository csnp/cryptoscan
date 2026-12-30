// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	// releaseConfigFile is the GoReleaser configuration. The release workflow
	// and a local snapshot build both read it.
	releaseConfigFile = "../../.goreleaser.yaml"

	// brewCommand installs a release without Go. Homebrew reads its argument
	// as the definition cryptoscan in the GitHub repository csnp/homebrew-tap.
	brewCommand = "brew install csnp/tap/cryptoscan"

	// tapDefinition is that same definition as .goreleaser.yaml names it:
	// repository owner, repository name, directory, definition name.
	tapDefinition = "csnp/homebrew-tap/Formula/cryptoscan"
)

// releaseConfig holds the part of .goreleaser.yaml that decides what
// brewCommand installs, and whether a build adds anything to the tagged commit.
type releaseConfig struct {
	Before yaml.Node `yaml:"before"`
	Builds []struct {
		Flags        []string  `yaml:"flags"`
		Ldflags      []string  `yaml:"ldflags"`
		ModTimestamp string    `yaml:"mod_timestamp"`
		Hooks        yaml.Node `yaml:"hooks"`
	} `yaml:"builds"`
	Changelog struct {
		Disable string `yaml:"disable"`
	} `yaml:"changelog"`
	Formulas []struct {
		Name       string `yaml:"name"`
		Directory  string `yaml:"directory"`
		Repository struct {
			Owner string `yaml:"owner"`
			Name  string `yaml:"name"`
			Token string `yaml:"token"`
		} `yaml:"repository"`
		SkipUpload string `yaml:"skip_upload"`
	} `yaml:"brews"`
	Casks []yaml.Node `yaml:"homebrew_casks"`
}

// homebrewProblems checks that config defines the one formula brewCommand
// names, and that no release uploads it: it reaches the tap by pull request.
func homebrewProblems(config string) []string {
	var cfg releaseConfig
	if err := yaml.Unmarshal([]byte(config), &cfg); err != nil {
		return []string{fmt.Sprintf(".goreleaser.yaml does not parse: %v", err)}
	}
	if len(cfg.Casks) > 0 {
		return []string{"homebrew_casks in .goreleaser.yaml: Homebrew quarantines the download of a cask, " +
			"and macOS does not start a quarantined binary that is not notarized; define a formula with brews"}
	}
	if len(cfg.Formulas) != 1 {
		return []string{fmt.Sprintf(".goreleaser.yaml has %d formulas under brews, and %s needs exactly one",
			len(cfg.Formulas), brewCommand)}
	}
	formula := cfg.Formulas[0]

	var problems []string
	if got := strings.Join([]string{formula.Repository.Owner, formula.Repository.Name, formula.Directory, formula.Name}, "/"); got != tapDefinition {
		problems = append(problems, fmt.Sprintf(".goreleaser.yaml defines %s, but %s installs %s",
			got, brewCommand, tapDefinition))
	}
	if formula.SkipUpload != "true" {
		problems = append(problems, "the formula goes to the tap by pull request; set skip_upload: true under brews")
	}
	if formula.Repository.Token != "" {
		problems = append(problems, "the formula is not uploaded, so remove the token under brews")
	}
	return problems
}

// releaseKeys are the parts .goreleaser.yaml may have. Others, such as
// publishers, before and dockers, run commands or send files somewhere.
var releaseKeys = []string{"version", "project_name", "builds", "archives", "checksum", "snapshot",
	"changelog", "release", "brews", "nfpms", "announce"}

// contentProblems checks that GoReleaser runs no command of ours, that a
// package runs none when it is installed, and that every file gets a checksum.
func contentProblems(config string) []string {
	var root yaml.Node
	var cfg struct {
		Checksum map[string]string `yaml:"checksum"`
		Release  struct {
			GitHub map[string]string `yaml:"github"`
		} `yaml:"release"`
	}
	if err := yaml.Unmarshal([]byte(config), &root); err != nil {
		return []string{fmt.Sprintf(".goreleaser.yaml does not parse: %v", err)}
	}
	if err := root.Decode(&cfg); err != nil {
		return []string{fmt.Sprintf("checksum or release in .goreleaser.yaml: %v", err)}
	}
	var problems []string
	top := root.Content[0]
	for i := 0; i < len(top.Content); i += 2 {
		if key := top.Content[i].Value; !slices.Contains(releaseKeys, key) {
			problems = append(problems, fmt.Sprintf("%s in .goreleaser.yaml is not a part a release has", key))
		}
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		for i, child := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 && (child.Value == "hooks" || child.Value == "scripts") {
				problems = append(problems, fmt.Sprintf("line %d of .goreleaser.yaml: %s runs commands; remove it", child.Line, child.Value))
			}
			walk(child)
		}
	}
	walk(top)
	if !maps.Equal(cfg.Checksum, map[string]string{"name_template": "checksums.txt", "algorithm": "sha256"}) {
		problems = append(problems, "checksums.txt holds the SHA-256 of every file; set only name_template and algorithm under checksum")
	}
	if !maps.Equal(cfg.Release.GitHub, map[string]string{"owner": "csnp", "name": "cryptoscan"}) {
		problems = append(problems, "the formula downloads from csnp/cryptoscan; name it under release")
	}
	return problems
}

// buildProblems checks that a build runs no command that could change the
// sources first, and that it writes no path or time of the machine it ran on.
func buildProblems(config string) []string {
	var cfg releaseConfig
	if err := yaml.Unmarshal([]byte(config), &cfg); err != nil {
		return []string{fmt.Sprintf(".goreleaser.yaml does not parse: %v", err)}
	}
	var problems []string
	if !cfg.Before.IsZero() {
		problems = append(problems, "before in .goreleaser.yaml runs commands that can change the tagged sources; remove it")
	}
	if cfg.Changelog.Disable != "true" {
		problems = append(problems, "the release notes come from CHANGELOG.md; set disable: true under changelog")
	}
	if len(cfg.Builds) == 0 {
		problems = append(problems, ".goreleaser.yaml has no builds")
	}
	for _, build := range cfg.Builds {
		if !build.Hooks.IsZero() {
			problems = append(problems, "hooks under builds can change what is released; remove them")
		}
		if !slices.Contains(build.Flags, "-trimpath") {
			problems = append(problems, "add -trimpath under flags, so that a binary holds no path of the build machine")
		}
		if build.ModTimestamp != "{{ .CommitTimestamp }}" {
			problems = append(problems, "set mod_timestamp to the commit's time, {{ .CommitTimestamp }}")
		}
		if !slices.Contains(build.Ldflags, "-X main.date={{.CommitDate}}") {
			problems = append(problems, "set main.date to the commit's time, {{.CommitDate}}")
		}
	}
	return problems
}

func readReleaseConfig(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(releaseConfigFile)
	if err != nil {
		t.Fatalf("read %s: %v", releaseConfigFile, err)
	}
	return string(data)
}

func TestReleaseDefinesTheHomebrewFormula(t *testing.T) {
	for _, problem := range homebrewProblems(readReleaseConfig(t)) {
		t.Error(problem)
	}
}

func TestReleaseBuildsTheTaggedSources(t *testing.T) {
	config := readReleaseConfig(t)
	for _, problem := range append(buildProblems(config), contentProblems(config)...) {
		t.Error(problem)
	}
}

// configCase changes one text of the real configuration and names the problem
// that the change has to raise.
type configCase struct{ name, old, new, problem string }

func checkConfigCases(t *testing.T, check func(string) []string, tests []configCase) {
	config := readReleaseConfig(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if strings.Count(config, tt.old) != 1 {
				t.Fatalf("%q is in the configuration %d times, want once", tt.old, strings.Count(config, tt.old))
			}
			problems := check(strings.Replace(config, tt.old, tt.new, 1))
			if len(problems) != 1 || !strings.Contains(problems[0], tt.problem) {
				t.Errorf("got problems %q, want one containing %q", problems, tt.problem)
			}
		})
	}
}

func TestHomebrewProblems(t *testing.T) {
	const tap = "      owner: csnp\n      name: homebrew-tap\n"
	checkConfigCases(t, homebrewProblems, []configCase{
		{"cask", "brews:\n", "homebrew_casks:\n", "define a formula with brews"},
		{"no formula", "brews:\n", "other:\n", "has 0 formulas"},
		{"two formulas", "brews:\n", "brews:\n  - name: other\n", "has 2 formulas"},
		{"another repository", tap, "      owner: csnp\n      name: tools\n", "defines csnp/tools/Formula/cryptoscan"},
		{"formula in the folder for casks", "directory: Formula", "directory: Casks", "defines csnp/homebrew-tap/Casks/cryptoscan"},
		{"uploaded", "skip_upload: true", "skip_upload: auto", "set skip_upload: true"},
		{"skip_upload not set", "    skip_upload: true\n", "", "set skip_upload: true"},
		{"token", tap, tap + "      token: \"{{ .Env.TAP }}\"\n", "remove the token"},
		{"does not parse", "version: 2\n", "version: [\n", "does not parse"},
	})
}

func TestContentProblems(t *testing.T) {
	checkConfigCases(t, contentProblems, []configCase{
		{"publisher", "announce:\n", "publishers:\n  - cmd: ./x.sh\nannounce:\n", "publishers in .goreleaser.yaml"},
		{"archive hook", "archives:\n  - id: default\n", "archives:\n  - id: default\n    hooks:\n      before:\n        - cmd: ./x.sh\n", "hooks runs commands"},
		{"package script", "    bindir: /usr/bin\n", "    bindir: /usr/bin\n    scripts:\n      postinstall: x.sh\n", "scripts runs commands"},
		{"no checksums", "checksum:\n", "checksum:\n  disable: true\n", "SHA-256 of every file"},
		{"checksums of some files", "checksum:\n", "checksum:\n  ids: [default]\n", "checksum"},
		{"another repository", "    owner: csnp\n    name: cryptoscan\n", "    owner: other\n    name: cryptoscan\n", "name it under release"},
	})
}

func TestBuildProblems(t *testing.T) {
	checkConfigCases(t, buildProblems, []configCase{
		{"before hooks", "version: 2\n", "version: 2\nbefore:\n  hooks:\n    - go generate ./...\n", "before in .goreleaser.yaml"},
		{"build hooks", "    flags:\n", "    hooks:\n      pre: go generate ./...\n    flags:\n", "hooks under builds"},
		{"own change log", "  disable: true\n", "  use: github\n", "come from CHANGELOG.md"},
		{"paths kept", "      - -trimpath\n", "", "-trimpath"},
		{"time of the build in the file", "{{ .CommitTimestamp }}", "{{ .Timestamp }}", "mod_timestamp"},
		{"time of the build in the binary", "main.date={{.CommitDate}}", "main.date={{.Date}}", "main.date"},
		{"no builds", "builds:\n", "other:\n", "has no builds"},
	})
}
