// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	// releaseConfigFile is the GoReleaser configuration. The release job and
	// a local snapshot build both read it.
	releaseConfigFile = "../../.goreleaser.yaml"

	// releaseActionPrefix begins the uses value of a workflow step that runs
	// GoReleaser.
	releaseActionPrefix = "goreleaser/goreleaser-action@"

	// brewCommand installs a release without Go. Homebrew reads its argument
	// as the definition cryptoscan in the GitHub repository csnp/homebrew-tap.
	brewCommand = "brew install csnp/tap/cryptoscan"

	// tapDefinition is that same definition as .goreleaser.yaml names it:
	// repository owner, repository name, directory, definition name.
	tapDefinition = "csnp/homebrew-tap/Formula/cryptoscan"
)

// envNamePattern matches a GoReleaser template that is one environment
// variable and nothing else, such as {{ .Env.HOMEBREW_TAP_TOKEN }}, and
// captures its name.
var envNamePattern = regexp.MustCompile(`^\{\{\s*\.Env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$`)

// homebrewFormula is one entry of brews.
type homebrewFormula struct {
	Name       string `yaml:"name"`
	Directory  string `yaml:"directory"`
	Repository struct {
		Owner string `yaml:"owner"`
		Name  string `yaml:"name"`
		Token string `yaml:"token"`
	} `yaml:"repository"`
	SkipUpload string `yaml:"skip_upload"`
}

// releaseConfig holds the part of .goreleaser.yaml that decides what
// brewCommand installs.
type releaseConfig struct {
	Formulas []homebrewFormula `yaml:"brews"`
	Casks    []yaml.Node       `yaml:"homebrew_casks"`
}

// releaseWorkflow holds the part of a GitHub Actions workflow that names the
// environment its GoReleaser steps run with.
type releaseWorkflow struct {
	Jobs map[string]struct {
		Steps []struct {
			Uses string            `yaml:"uses"`
			With map[string]string `yaml:"with"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// homebrewProblems checks that the GoReleaser configuration config defines the
// one formula brewCommand names, and that an upload to the tap has a token of
// its own, which the release step in workflow passes. It returns one message
// per problem.
func homebrewProblems(config, workflow string) []string {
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
	if formula.SkipUpload == "true" {
		return problems
	}

	// GITHUB_TOKEN, which GitHub gives each job, cannot write to another
	// repository.
	token := envNamePattern.FindStringSubmatch(formula.Repository.Token)
	if token == nil || token[1] == "GITHUB_TOKEN" {
		return append(problems, ".goreleaser.yaml uploads to the tap without a token of its own; "+
			"write it as one variable, such as {{ .Env.HOMEBREW_TAP_TOKEN }}")
	}
	passed, err := releaseStepSets(workflow, token[1])
	if err != nil {
		return append(problems, fmt.Sprintf("the release workflow does not parse: %v", err))
	}
	if !passed {
		problems = append(problems, fmt.Sprintf(".goreleaser.yaml uploads to the tap with %s, "+
			"but no release step in the workflow sets it", token[1]))
	}
	return problems
}

// releaseStepSets reports whether workflow has a step that runs goreleaser
// release, other than a snapshot, with the environment variable name set.
func releaseStepSets(workflow, name string) (bool, error) {
	var wf releaseWorkflow
	if err := yaml.Unmarshal([]byte(workflow), &wf); err != nil {
		return false, err
	}
	for _, job := range wf.Jobs {
		for _, step := range job.Steps {
			args := strings.Fields(step.With["args"])
			if !strings.HasPrefix(step.Uses, releaseActionPrefix) || len(args) == 0 || args[0] != "release" ||
				strings.Contains(step.With["args"], "--snapshot") {
				continue
			}
			if step.Env[name] != "" {
				return true, nil
			}
		}
	}
	return false, nil
}

// TestReleaseDefinesTheHomebrewFormula fails when a release would not write
// the formula brewCommand names, or would upload it to the tap without a token
// of its own. It cannot tell whether that token may write to the tap, and it
// does not ask for the upload to be switched on.
func TestReleaseDefinesTheHomebrewFormula(t *testing.T) {
	config, err := os.ReadFile(releaseConfigFile)
	if err != nil {
		t.Fatalf("read %s: %v", releaseConfigFile, err)
	}
	workflow, err := os.ReadFile(filepath.Join(workflowDir, "ci.yml"))
	if err != nil {
		t.Fatalf("read the workflow that runs the release: %v", err)
	}
	for _, problem := range homebrewProblems(string(config), string(workflow)) {
		t.Error(problem)
	}
}

func TestHomebrewProblems(t *testing.T) {
	const (
		tapRepository = "      owner: csnp\n      name: homebrew-tap\n"
		tapToken      = "      token: \"{{ .Env.HOMEBREW_TAP_TOKEN }}\"\n"
		tap           = tapRepository + tapToken
		inFormula     = "    directory: Formula\n"
		notUploaded   = inFormula + "    skip_upload: true\n"
		uploaded      = inFormula + "    skip_upload: auto\n"
		cask          = "homebrew_casks:\n  - name: cryptoscan\n"
	)
	// formula returns a configuration with one formula: its name, what its
	// repository holds and the keys after that.
	formula := func(name, repository, rest string) string {
		return "brews:\n  - name: " + name + "\n    repository:\n" + repository + rest
	}

	const (
		goreleaser = "goreleaser/goreleaser-action@v6"
		tapEnv     = "          HOMEBREW_TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}\n"
	)
	// step returns a workflow step that passes env on top of GITHUB_TOKEN.
	step := func(uses, args, env string) string {
		return "      - uses: " + uses + "\n" +
			"        with:\n" +
			"          args: " + args + "\n" +
			"        env:\n" +
			"          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n" +
			env
	}
	// workflow returns a workflow whose one job checks out the repository and
	// then runs steps.
	workflow := func(steps ...string) string {
		return "jobs:\n  release:\n    steps:\n      - uses: actions/checkout@v4\n" + strings.Join(steps, "")
	}
	release := step(goreleaser, "release --clean", "")

	const (
		noStep  = "uploads to the tap with HOMEBREW_TAP_TOKEN, but no release step"
		noToken = "uploads to the tap without a token of its own"
	)
	tests := []struct {
		name     string
		config   string
		workflow string
		problems []string // text each expected problem contains, in order
	}{
		{"formula that is not uploaded", formula("cryptoscan", tap, notUploaded), workflow(release), nil},
		{"cask", cask, workflow(release), []string{"define a formula with brews"}},
		{"formula and cask", formula("cryptoscan", tap, notUploaded) + cask, workflow(release), []string{"define a formula with brews"}},
		{"no Homebrew definition", "version: 2\n", workflow(release), []string{"has 0 formulas"}},
		{"two formulas", formula("cryptoscan", tap, notUploaded) + "  - name: other\n", workflow(release), []string{"has 2 formulas"}},
		{"another owner", formula("cryptoscan", "      owner: other\n      name: homebrew-tap\n", notUploaded), workflow(release), []string{"defines other/homebrew-tap/Formula/cryptoscan, but " + brewCommand + " installs " + tapDefinition}},
		{"another repository", formula("cryptoscan", "      owner: csnp\n      name: tools\n", notUploaded), workflow(release), []string{"defines csnp/tools/Formula/cryptoscan"}},
		{"formula in the folder for casks", formula("cryptoscan", tap, "    directory: Casks\n    skip_upload: true\n"), workflow(release), []string{"defines csnp/homebrew-tap/Casks/cryptoscan"}},
		{"another formula name", formula("scan", tap, notUploaded), workflow(release), []string{"defines csnp/homebrew-tap/Formula/scan"}},
		{"another formula name, uploaded without the token", formula("scan", tap, uploaded), workflow(release), []string{"defines csnp/homebrew-tap/Formula/scan", noStep}},
		{"uploaded with the token", formula("cryptoscan", tap, uploaded), workflow(step(goreleaser, "release --clean", tapEnv)), nil},
		{"uploaded without the token", formula("cryptoscan", tap, uploaded), workflow(release), []string{noStep}},
		{"uploaded with an empty token", formula("cryptoscan", tap, uploaded), workflow(step(goreleaser, "release --clean", "          HOMEBREW_TAP_TOKEN: \"\"\n")), []string{noStep}},
		{"uploaded because skip_upload is not set", formula("cryptoscan", tap, inFormula), workflow(release), []string{noStep}},
		{"uploaded with no token named", formula("cryptoscan", tapRepository, uploaded), workflow(release), []string{noToken}},
		{"uploaded with a variable outside a template", formula("cryptoscan", tapRepository+"      token: \".Env.HOMEBREW_TAP_TOKEN\"\n", uploaded), workflow(step(goreleaser, "release --clean", tapEnv)), []string{noToken}},
		{"uploaded with text before the variable", formula("cryptoscan", tapRepository+"      token: \"x{{ .Env.HOMEBREW_TAP_TOKEN }}\"\n", uploaded), workflow(step(goreleaser, "release --clean", tapEnv)), []string{noToken}},
		{"uploaded with text after the variable", formula("cryptoscan", tapRepository+"      token: \"{{ .Env.HOMEBREW_TAP_TOKEN }}x\"\n", uploaded), workflow(step(goreleaser, "release --clean", tapEnv)), []string{noToken}},
		{"uploaded with a token that can be empty", formula("cryptoscan", tapRepository+"      token: '{{ envOrDefault \"HOMEBREW_TAP_TOKEN\" \"\" }}'\n", uploaded), workflow(step(goreleaser, "release --clean", tapEnv)), []string{noToken}},
		{"uploaded with a token that falls back to the one of the job", formula("cryptoscan", tapRepository+"      token: '{{ if .Env.HOMEBREW_TAP_TOKEN }}{{ .Env.HOMEBREW_TAP_TOKEN }}{{ else }}{{ .Env.GITHUB_TOKEN }}{{ end }}'\n", uploaded), workflow(step(goreleaser, "release --clean", tapEnv)), []string{noToken}},
		{"uploaded with the token of the job", formula("cryptoscan", tapRepository+"      token: \"{{ .Env.GITHUB_TOKEN }}\"\n", uploaded), workflow(release), []string{noToken}},
		{"token on a snapshot beside the release", formula("cryptoscan", tap, uploaded), workflow(step(goreleaser, "release --snapshot --clean", tapEnv), release), []string{noStep}},
		{"token on a build beside the release", formula("cryptoscan", tap, uploaded), workflow(step(goreleaser, "build --clean", tapEnv), release), []string{noStep}},
		{"token on a step without args beside the release", formula("cryptoscan", tap, uploaded), workflow(step(goreleaser, "", tapEnv), release), []string{noStep}},
		{"token on another action beside the release", formula("cryptoscan", tap, uploaded), workflow(step("actions/cache@v4", "release", tapEnv), release), []string{noStep}},
		{"workflow that does not parse", formula("cryptoscan", tap, uploaded), "jobs: [\n", []string{"the release workflow does not parse"}},
		{"configuration that does not parse", "brews: [\n", workflow(release), []string{".goreleaser.yaml does not parse"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := homebrewProblems(tt.config, tt.workflow)
			if len(problems) != len(tt.problems) {
				t.Fatalf("got problems %q, want %d", problems, len(tt.problems))
			}
			for i, want := range tt.problems {
				if !strings.Contains(problems[i], want) {
					t.Errorf("problem %d = %q, want one containing %q", i, problems[i], want)
				}
			}
		})
	}
}
