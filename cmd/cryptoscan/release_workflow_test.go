// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// workflowFile holds the part of a GitHub Actions workflow that decides what
// it runs, when, and with which rights.
type workflowFile struct {
	Name        string                 `yaml:"name"`
	On          yaml.Node              `yaml:"on"`
	Permissions yaml.Node              `yaml:"permissions"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	If          string            `yaml:"if"`
	Needs       string            `yaml:"needs"`
	RunsOn      string            `yaml:"runs-on"`
	Uses        string            `yaml:"uses"`
	Permissions yaml.Node         `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Steps       []workflowStep    `yaml:"steps"`
}

type workflowStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

// id is the name of a step or, where it has none, what it runs.
func (s workflowStep) id() string {
	if s.Name != "" {
		return s.Name
	}
	action, _, _ := strings.Cut(s.Uses, "@")
	return action + s.Run
}

// lines returns what a step is given and what it runs, one item a line. The
// commit id of an action is left out.
func (s workflowStep) lines() []string {
	var lines []string
	for _, values := range []map[string]string{s.With, s.Env} {
		var part []string
		for key, value := range values {
			part = append(part, key+": "+value)
		}
		sort.Strings(part)
		lines = append(lines, part...)
	}
	for _, line := range strings.Split(s.Run, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

var (
	// usesLine matches a line that names an action or a reusable workflow.
	usesLine = regexp.MustCompile(`^\s*(?:-\s+)?["']?uses["']?\s*:\s*(.*)$`)

	// pinnedAction matches an action named by its full commit id, with the
	// version that id stands for in a comment.
	pinnedAction = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)

	// secretUse matches the secrets context in any spelling, and secrets:
	// inherit. It captures the name in secrets.NAME.
	secretUse = regexp.MustCompile(`(?i)\bsecrets\b(?:\.(\w+))?`)

	// tokenUse matches the token in any spelling, and a whole context that
	// holds it.
	tokenUse = regexp.MustCompile(`(?i)token|tojson`)

	// githubRunner matches a machine that GitHub runs, at a fixed version.
	githubRunner = regexp.MustCompile(`^ubuntu-\d\d\.\d\d$`)
)

// goTestTimeout gives a package more time than the 10 minutes go test allows.
const goTestTimeout = "-timeout 20m"

// mayWrite reports whether a permissions value gives more than read access.
func mayWrite(permissions yaml.Node) bool {
	if permissions.Kind != yaml.MappingNode {
		return permissions.Value != "read-all"
	}
	for i := 1; i < len(permissions.Content); i += 2 {
		if v := permissions.Content[i].Value; v != "read" && v != "none" {
			return true
		}
	}
	return false
}

// runsOnTag reports whether a pushed tag starts a workflow. A push without a
// branch filter counts tags too.
func runsOnTag(on yaml.Node) bool {
	if on.Kind != yaml.MappingNode {
		return on.Value == "push" || slices.ContainsFunc(on.Content, func(n *yaml.Node) bool { return n.Value == "push" })
	}
	for i := 0; i+1 < len(on.Content); i += 2 {
		if on.Content[i].Value != "push" {
			continue
		}
		var filter map[string]yaml.Node
		if err := on.Content[i+1].Decode(&filter); err != nil {
			return true
		}
		_, branches := filter["branches"]
		_, tags := filter["tags"]
		_, ignored := filter["tags-ignore"]
		return !branches || tags || ignored
	}
	return false
}

// workflowProblems checks the rules that every workflow keeps. files maps each
// file name to its content.
func workflowProblems(files map[string]string) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	seen := map[string]string{}
	for _, name := range names {
		var wf workflowFile
		if err := yaml.Unmarshal([]byte(files[name]), &wf); err != nil {
			add("%s does not parse: %v", name, err)
			continue
		}
		pins, steps := 0, 0
		for i, line := range strings.Split(files[name], "\n") {
			if m := usesLine.FindStringSubmatch(line); m != nil {
				pins++
				if !pinnedAction.MatchString(m[1]) {
					add("%s:%d: name the action by its full commit id, with its version as a comment: %s", name, i+1, m[1])
				}
			}
			if strings.Contains(line, "go test") && !strings.Contains(line, goTestTimeout) {
				add("%s:%d: go test stops a package after 10 minutes, and internal/cli can take that long; add %s", name, i+1, goTestTimeout)
			}
			code, _, _ := strings.Cut(line, " #")
			for _, m := range secretUse.FindAllStringSubmatch(code, -1) {
				if m[1] != "GITHUB_TOKEN" {
					add("%s:%d: no workflow needs a secret other than GITHUB_TOKEN: %s", name, i+1, strings.TrimSpace(line))
				}
			}
		}
		for _, event := range []string{"pull_request_target", "workflow_run"} {
			if strings.Contains(files[name], event) {
				add("%s: %s runs with the rights of this repository on code from outside", name, event)
			}
		}
		if wf.Permissions.IsZero() || mayWrite(wf.Permissions) {
			add("%s: set permissions at the top of the file, read only", name)
		}
		if name != "release.yml" && runsOnTag(wf.On) {
			add("%s: only release.yml runs on a tag", name)
		}
		for id, job := range wf.Jobs {
			if other := seen[id]; other != "" {
				add("job %s is in %s and %s; the required checks go by job name", id, other, name)
			}
			seen[id] = name
			publishes := name == "release.yml" && id == "publish"
			if !publishes && !job.Permissions.IsZero() && mayWrite(job.Permissions) {
				add("%s: job %s may write; only publish in release.yml may", name, id)
			}
			if text, err := yaml.Marshal(job); !publishes && (err != nil || tokenUse.Match(text)) {
				add("%s: job %s needs no token", name, id)
			}
			if job.Uses != "" {
				steps++
			} else if !githubRunner.MatchString(job.RunsOn) {
				add("%s: job %s runs on %q; name a machine of GitHub's, such as ubuntu-24.04", name, id, job.RunsOn)
			}
			for _, step := range job.Steps {
				if step.Uses != "" {
					steps++
				}
				if strings.Contains(step.Run, "${{") {
					add("%s: job %s puts an expression into a script; pass it through env", name, id)
				}
				if strings.HasPrefix(step.Uses, "actions/checkout@") && step.With["persist-credentials"] != "false" {
					add("%s: job %s keeps the token on disk; set persist-credentials: false", name, id)
				}
			}
		}
		if pins != steps {
			add("%s: %d actions are used and %d were checked; write each uses on a line of its own", name, steps, pins)
		}
	}
	return problems
}

// jobRule is what one job of release.yml has to be.
type jobRule struct {
	needs, cond string
	permissions map[string]string
	everyLine   bool // the steps have the lines below and no others
	steps       []stepRule
}

// stepRule names a step, the event it is limited to, and lines it has to have.
// An item with line breaks is a run of lines that belong together.
type stepRule struct {
	id, cond string
	lines    []string
}

const (
	onPush = "github.event_name == 'push'"
	tagNow = `now=$(gh api "repos/$GH_REPO/commits/$GITHUB_REF" --jq .sha)`
)

var releaseJobs = map[string]jobRule{
	"check": {steps: []stepRule{
		{id: "actions/checkout"}, {id: "actions/setup-go"},
		{id: "go mod tidy -diff"}, {id: "go vet ./..."}, {id: "go test -timeout 20m ./..."},
	}},
	"build": {needs: "check", steps: []stepRule{
		{id: "actions/checkout"}, {id: "actions/setup-go"},
		{id: "Check that go install can serve the tag", cond: onPush},
		{id: "Take the release notes from the change log", cond: onPush},
		{id: "Build the archives and packages", lines: []string{
			"echo \"$GORELEASER_SHA256  goreleaser_Linux_x86_64.tar.gz\" | sha256sum --strict -c -\n" +
				"tar -xzf goreleaser_Linux_x86_64.tar.gz goreleaser",
			"if [ \"$GITHUB_EVENT_NAME\" = push ]; then\nexport GORELEASER_CURRENT_TAG=$GITHUB_REF_NAME\nset -- --skip=publish\n" +
				"else\nset -- --snapshot\nfi\n\"$RUNNER_TEMP/goreleaser\" release --clean \"$@\"",
		}},
		{id: "Check that each binary holds the tagged commit unchanged", lines: []string{
			`git diff --exit-code "$GITHUB_SHA"`,
			"for b in dist/cryptoscan_*/cryptoscan*; do\ngo version -m \"$b\" > \"$RUNNER_TEMP/info\"\n" +
				`if ! grep -qF "vcs.revision=$GITHUB_SHA" "$RUNNER_TEMP/info" || ! grep -qF "vcs.modified=false" "$RUNNER_TEMP/info"; then` + "\n" +
				`echo "::error::$b was not built from $GITHUB_SHA unchanged"; exit 1` + "\nfi\nn=$((n + 1))\ndone\n" +
				`if [ "$n" -ne 6 ]; then echo "::error::$n binaries were built, and a release has 6"; exit 1; fi`,
		}},
		{id: "Collect the files", cond: onPush},
		{id: "actions/upload-artifact", cond: onPush},
	}},
	"publish": {
		needs: "build", cond: onPush, everyLine: true,
		permissions: map[string]string{"contents": "write", "id-token": "write", "attestations": "write"},
		steps: []stepRule{
			{id: "actions/download-artifact", lines: []string{"name: release", "path: release"}},
			{id: "Check the files against their checksums", lines: []string{
				"test -s release/notes.md",
				"cd release/assets",
				"sha256sum --strict -c checksums.txt",
				`test "$(find . -type f | wc -l)" -eq "$(($(wc -l < checksums.txt) + 1))"`,
			}},
			{id: "Check that the tag has not moved", lines: []string{
				"GH_REPO: ${{ github.repository }}", "GH_TOKEN: ${{ github.token }}",
				tagNow,
				`if [ "$now" != "$GITHUB_SHA" ]; then`,
				`echo "::error::$GITHUB_REF_NAME now points at $now, and these files come from $GITHUB_SHA"; exit 1`,
				"fi",
			}},
			{id: "actions/attest-build-provenance", lines: []string{"subject-path: release/assets/*"}},
			{id: "Publish the release", lines: []string{
				"GH_REPO: ${{ github.repository }}", "GH_TOKEN: ${{ github.token }}",
				tagNow,
				`if [ "$now" != "$GITHUB_SHA" ]; then echo "::error::$GITHUB_REF_NAME moved to $now"; exit 1; fi`,
				`gh release create "$GITHUB_REF_NAME" --verify-tag --title "$GITHUB_REF_NAME" --notes-file release/notes.md release/assets/*`,
			}},
		},
	},
}

// jobProblems compares the jobs of release.yml with releaseJobs.
func jobProblems(jobs map[string]workflowJob) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if len(jobs) != len(releaseJobs) {
		add("release.yml has %d jobs, and a release has check, build and publish", len(jobs))
	}
	for id, rule := range releaseJobs {
		job := jobs[id]
		if job.Needs != rule.needs || job.If != rule.cond {
			add("job %s has needs: %q and if: %q, want %q and %q", id, job.Needs, job.If, rule.needs, rule.cond)
		}
		permissions := map[string]string{}
		if err := job.Permissions.Decode(&permissions); (err != nil && !job.Permissions.IsZero()) || !maps.Equal(permissions, rule.permissions) {
			add("job %s has the permissions %v, want %v", id, permissions, rule.permissions)
		}
		if rule.everyLine && len(job.Env) > 0 {
			add("job %s sets env for all its steps; set it on the step that needs it", id)
		}
		var have, want []string
		for _, step := range job.Steps {
			have = append(have, step.id())
		}
		for _, step := range rule.steps {
			want = append(want, step.id)
		}
		if !slices.Equal(have, want) {
			add("job %s has the steps %q, want %q", id, have, want)
			continue
		}
		for i, step := range rule.steps {
			if job.Steps[i].If != step.cond {
				add("step %q in %s has if: %q, want %q", step.id, id, job.Steps[i].If, step.cond)
			}
			lines := job.Steps[i].lines()
			if rule.everyLine && !slices.Equal(lines, step.lines) {
				add("step %q in %s has the lines %q, want %q", step.id, id, lines, step.lines)
			}
			for _, line := range step.lines {
				if !strings.Contains("\n"+strings.Join(lines, "\n")+"\n", "\n"+line+"\n") {
					add("step %q in %s has lost: %s", step.id, id, line)
				}
			}
		}
	}
	return problems
}

// releaseProblems checks the rules that only release.yml keeps.
func releaseProblems(release, ci string) []string {
	var wf, checks workflowFile
	// A key that workflowFile does not have, such as continue-on-error or
	// shell, can take the effect from a check, so it is an error here.
	decoder := yaml.NewDecoder(strings.NewReader(release))
	decoder.KnownFields(true)
	if err := decoder.Decode(&wf); err != nil {
		return []string{fmt.Sprintf("release.yml does not parse: %v", err)}
	}
	if err := yaml.Unmarshal([]byte(ci), &checks); err != nil {
		return []string{fmt.Sprintf("ci.yml does not parse: %v", err)}
	}
	problems := jobProblems(wf.Jobs)
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	var on struct {
		Push     map[string][]string `yaml:"push"`
		Dispatch yaml.Node           `yaml:"workflow_dispatch"`
	}
	if err := wf.On.Decode(&on); err != nil || len(wf.On.Content) != 4 || on.Dispatch.IsZero() || len(on.Push) != 1 ||
		!slices.Equal(on.Push["tags"], []string{"v[0-9]+.[0-9]+.[0-9]+"}) {
		add("release.yml runs on a tag such as v1.2.3 or by hand, and on nothing else")
	}

	goVersion := func(job workflowJob) (version, cache string) {
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/setup-go@") {
				return step.With["go-version"], step.With["cache"]
			}
			if strings.HasPrefix(step.Uses, "actions/cache") {
				add("a cache could bring in files that the tagged commit does not have")
			}
		}
		return "", ""
	}
	tests, _ := goVersion(checks.Jobs["test"])
	for _, id := range []string{"check", "build"} {
		version, cache := goVersion(wf.Jobs[id])
		if version == "" || version != tests {
			add("release.yml uses Go %q in %s and ci.yml tests with Go %q; change them together", version, id, tests)
		}
		if cache != "false" {
			add("a cache could bring in files that the tagged commit does not have; set cache: false in %s", id)
		}
	}
	for _, step := range wf.Jobs["build"].Steps {
		for _, command := range []string{"go test", "go run", "go generate"} {
			if strings.Contains(step.Run, command) {
				add("%s in the build job runs code of the repository beside the files it builds", command)
			}
		}
	}
	return problems
}

func readWorkflows(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(workflowDir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(workflowDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = strings.ReplaceAll(string(data), "\r\n", "\n")
	}
	if files["release.yml"] == "" || files["ci.yml"] == "" {
		t.Fatal("release.yml or ci.yml is missing")
	}
	return files
}

func allWorkflowProblems(files map[string]string) []string {
	return append(workflowProblems(files), releaseProblems(files["release.yml"], files["ci.yml"])...)
}

func TestWorkflowsKeepTheReleaseRules(t *testing.T) {
	for _, problem := range allWorkflowProblems(readWorkflows(t)) {
		t.Error(problem)
	}
}

// Each case undoes one rule in the real files, and the check has to say so.
func TestWorkflowProblems(t *testing.T) {
	const (
		checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
		download = "      - uses: actions/download-artifact@"
		buildJob = "  build:\n"
	)
	tests := []struct{ name, file, old, new, problem string }{
		{"action by tag", "ci.yml", checkout, "actions/checkout@v7", "full commit id"},
		{"action by short id", "release.yml", checkout, "actions/checkout@3d3c42e5 # v7.0.1", "full commit id"},
		{"action without its version", "release.yml", checkout, strings.TrimSuffix(checkout, " # v7.0.1"), "full commit id"},
		{"action in braces", "ci.yml", "- run: go build ./...", "- {uses: actions/cache@v4}", "a line of its own"},
		{"no permissions", "ci.yml", "permissions:\n  contents: read\n", "", "set permissions at the top"},
		{"write at the top", "release.yml", "permissions:\n  contents: read\n", "permissions: write-all\n", "set permissions at the top"},
		{"write in the build job", "release.yml", buildJob, buildJob + "    permissions:\n      contents: write\n", "job build may write"},
		{"write in ci.yml", "ci.yml", "  lint:\n", "  lint:\n    permissions: write-all\n", "job lint may write"},
		{"checkout in the publish job", "release.yml", download, "      - uses: " + checkout + "\n        with:\n          persist-credentials: false\n" + download, "job publish has the steps"},
		{"clone in the publish job", "release.yml", "          test -s release/notes.md\n", "          git clone https://example.com/x\n", "in publish has the lines"},
		{"another secret", "release.yml", "${{ github.token }}", "${{ secrets.OTHER }}", "no workflow needs a secret"},
		{"another secret in brackets", "release.yml", "${{ github.token }}", "${{ secrets['OTHER'] }}", "no workflow needs a secret"},
		{"all secrets", "ci.yml", "go build ./...", "echo '${{ toJSON(secrets) }}'", "no workflow needs a secret"},
		{"token in the build job", "release.yml", "          mkdir -p", "          GH_TOKEN=x mkdir -p", "needs no token"},
		{"token left on disk", "ci.yml", "          persist-credentials: false\n", "          fetch-depth: 1\n", "persist-credentials"},
		{"pull_request_target", "ci.yml", "  pull_request:\n", "  pull_request_target:\n", "code from outside"},
		{"release from a branch", "release.yml", "    tags: [", "    branches: [main]\n    tags: [", "on nothing else"},
		{"release from any v tag", "release.yml", "'v[0-9]+.[0-9]+.[0-9]+'", "'v*'", "on nothing else"},
		{"trial that publishes", "release.yml", "    needs: build\n    if: github.event_name == 'push'\n", "    needs: build\n", "job publish has needs"},
		{"cache in the build job", "release.yml", "          cache: false\n", "", "set cache: false"},
		{"another Go", "release.yml", "'1.26.12'", "'1.26.11'", "change them together"},
		{"build that does not wait for the tests", "release.yml", "    needs: check\n", "", "job build has needs"},
		{"release without tests", "release.yml", "      - run: go test -timeout 20m ./...\n", "", "job check has the steps"},
		{"tests in the build job", "release.yml", "          mkdir -p", "          go test -timeout 20m ./...\n          mkdir -p", "beside the files it builds"},
		{"tests with the short limit", "ci.yml", "go test -timeout 20m", "go test", "-timeout 20m"},
		{"expression in a script", "release.yml", "          mkdir -p", "          echo ${{ github.ref_name }}; mkdir -p", "through env"},
		{"token for the whole build job", "release.yml", "      GORELEASER_VERSION: 2.20.7\n", "      GORELEASER_VERSION: 2.20.7\n      X: ${{ github['token'] }}\n", "needs no token"},
		{"own runner", "release.yml", "    if: " + onPush + "\n    runs-on: ubuntu-24.04\n", "    if: " + onPush + "\n    runs-on: self-hosted\n", "a machine of GitHub's"},
		{"ci.yml on a tag", "ci.yml", "    branches: [main]\n", "    branches: [main]\n    tags: ['v*']\n", "only release.yml runs on a tag"},
		{"ci.yml on every push", "ci.yml", "  push:\n    branches: [main]\n", "  push:\n", "only release.yml runs on a tag"},
		{"one more right in publish", "release.yml", "      contents: write\n", "      contents: write\n      packages: write\n", "job publish has the permissions"},
		{"check that may fail", "release.yml", "      - name: Check the files against", "      - continue-on-error: true\n        name: Check the files against", "continue-on-error"},
		{"GoReleaser unchecked", "release.yml", " | sha256sum --strict -c -\n", "\n", "has lost: echo \"$GORELEASER_SHA256"},
		{"build that publishes", "release.yml", "set -- --skip=publish", "set --", "has lost: if [ \"$GITHUB_EVENT_NAME\""},
		{"trial without snapshot", "release.yml", "set -- --snapshot", "set --", "has lost: if [ \"$GITHUB_EVENT_NAME\""},
		{"changed sources", "release.yml", "          git diff --exit-code \"$GITHUB_SHA\"\n", "", "has lost: git diff"},
		{"binary check that passes", "release.yml", "unchanged\"; exit 1", "unchanged\"", "has lost: for b in"},
		{"fewer binaries", "release.yml", "-ne 6", "-lt 1", "has lost: for b in"},
		{"publish without checksums", "release.yml", "          sha256sum --strict -c checksums.txt\n", "", "has lost: sha256sum"},
		{"moved tag attested", "release.yml", "      - name: Check that the tag has not moved\n", "      - name: Look at the tag\n", "job publish has the steps"},
		{"moved tag published", "release.yml", "moved to $now\"; exit 1", "moved to $now\"", "\"Publish the release\" in publish has lost"},
		{"release that makes its tag", "release.yml", " --verify-tag", "", "has lost: gh release create"},
		{"some files attested", "release.yml", "subject-path: release/assets/*", "subject-path: release/assets/*.zip", "has lost: subject-path"},
		{"script fetched in publish", "release.yml", "          test -s release/notes.md\n", "          test -s release/notes.md\n          curl -s https://example.com/x | bash\n", "in publish has the lines"},
		{"release in another repository", "release.yml", "GH_REPO: ${{ github.repository }}", "GH_REPO: example/other", "has lost: GH_REPO"},
		{"job name used twice", "release.yml", buildJob, "  test:\n    runs-on: ubuntu-24.04\n" + buildJob, "required checks"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := readWorkflows(t)
			if !strings.Contains(files[tt.file], tt.old) {
				t.Fatalf("%s does not contain %q", tt.file, tt.old)
			}
			files[tt.file] = strings.Replace(files[tt.file], tt.old, tt.new, 1)
			problems := allWorkflowProblems(files)
			if !strings.Contains(strings.Join(problems, "\n"), tt.problem) {
				t.Errorf("got problems %q, want one containing %q", problems, tt.problem)
			}
		})
	}
}

// runReleaseStep runs the script of one step of release.yml in dir, the way a
// GitHub runner does, and returns its output.
func runReleaseStep(t *testing.T, step, dir string, env ...string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil || filepath.Separator != '/' {
		t.Skip("the release steps are bash scripts for Linux")
	}
	var wf workflowFile
	if err := yaml.Unmarshal([]byte(readWorkflows(t)["release.yml"]), &wf); err != nil {
		t.Fatal(err)
	}
	for _, job := range wf.Jobs {
		for _, s := range job.Steps {
			if s.Name == step {
				cmd := exec.Command(bash, "-e", "-c", s.Run)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), env...)
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
		}
	}
	t.Fatalf("release.yml has no step %q", step)
	return "", nil
}

// go install refuses v2.0.0 of a module whose path does not end in /v2, and a
// build of that tag gives no warning.
func TestReleaseStopsATagGoInstallRefuses(t *testing.T) {
	const path = "github.com/csnp/cryptoscan"
	tests := []struct {
		module, tag string
		fits        bool
	}{
		{path, "v0.9.0", true},
		{path, "v1.6.0", true},
		{path, "v1.10.12", true},
		{path, "v2.0.0", false},
		{path, "v10.0.0", false},
		{path, "v01.6.0", false},
		{path, "v1.06.0", false},
		{path + "/v2", "v2.0.0", true},
		{path + "/v2", "v1.6.0", false},
		{path + "/v2", "v3.0.0", false},
	}
	for _, tt := range tests {
		t.Run(tt.module+"@"+tt.tag, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "go.mod"), "module "+tt.module+"\n\ngo 1.21\n")
			out, err := runReleaseStep(t, "Check that go install can serve the tag", dir, "GITHUB_REF_NAME="+tt.tag, "GOWORK=off")
			if (err == nil) != tt.fits {
				t.Errorf("fits = %v, want %v:\n%s", err == nil, tt.fits, out)
			}
			if !tt.fits && !strings.Contains(out, "::error::tag "+tt.tag) {
				t.Errorf("the step does not say what is wrong:\n%s", out)
			}
		})
	}
}

func TestReleaseNotesComeFromTheChangeLog(t *testing.T) {
	const log = "# Changelog\n\n## [Unreleased]\n\n- later\n\n## [1.6.0] - 2030-01-02\n\n- now, see [the page](docs/ci.md#a)\n\n" +
		"## [1.6.1] - not released yet\n\n- soon\n\n## [1.5.0] - 2029-01-02\n\n- before\n\n## [1.4.0] - 2028-01-02\n\n" +
		"## [1.3.0]\n\n- no date\n\n## [1.2.0] - 2027-01\n\n- half a date\n"
	for tag, want := range map[string]string{
		"v1.6.0": "- now, see [the page](https://github.com/csnp/cryptoscan/blob/v1.6.0/docs/ci.md#a)",
		"v1.5.0": "- before",
		"v1.6.1": "", // a section that says it is not released yet
		"v1.4.0": "", // an empty section
		"v1.2.0": "", // a section with half a date
		"v1.3.0": "", // a section without a date
		"v1.7.0": "", // no section
		"v1.6":   "",
	} {
		t.Run(tag, func(t *testing.T) {
			dir, temp := t.TempDir(), t.TempDir()
			writeFile(t, filepath.Join(dir, "CHANGELOG.md"), log)
			out, err := runReleaseStep(t, "Take the release notes from the change log", dir, "GITHUB_REF_NAME="+tag, "RUNNER_TEMP="+temp)
			if want == "" {
				if err == nil {
					t.Error("the step passed, and the change log has no notes for this tag")
				}
				return
			}
			if err != nil {
				t.Fatalf("%v:\n%s", err, out)
			}
			notes, err := os.ReadFile(filepath.Join(temp, "release", "notes.md"))
			if err != nil {
				t.Fatal(err)
			}
			body, footer, _ := strings.Cut(string(notes), "\n---\n")
			if strings.TrimSpace(body) != want {
				t.Errorf("notes are %q, want %q", body, want)
			}
			if !strings.Contains(footer, "/blob/"+tag+"/README.md#download-a-binary") {
				t.Errorf("the notes do not say how to check a download: %q", footer)
			}
		})
	}
}

// A relative link works in CHANGELOG.md and not on the release page. The step
// above rewrites those into docs/.
func TestChangeLogLinksWorkOnTheReleasePage(t *testing.T) {
	data, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`\]\(([^)\s]+)\)`).FindAllStringSubmatch(string(data), -1)
	if len(links) == 0 {
		t.Fatal("found no link, so this test checked nothing")
	}
	for _, link := range links {
		if !strings.HasPrefix(link[1], "https://") && !strings.HasPrefix(link[1], "docs/") {
			t.Errorf("CHANGELOG.md links to %s; use a page under docs/ or a full address", link[1])
		}
	}
}

func TestPublishStopsOnAChecksumMismatch(t *testing.T) {
	if err := exec.Command("sha256sum", "--strict", "--version").Run(); err != nil {
		t.Skip("needs the sha256sum of a Linux runner")
	}
	for name, change := range map[string]func(t *testing.T, assets string){
		"unchanged": nil,
		"changed":   func(t *testing.T, assets string) { writeFile(t, filepath.Join(assets, "a.zip"), "other") },
		"added":     func(t *testing.T, assets string) { writeFile(t, filepath.Join(assets, "c.zip"), "c") },
		"missing": func(t *testing.T, assets string) {
			if err := os.Remove(filepath.Join(assets, "a.zip")); err != nil {
				t.Fatal(err)
			}
		},
		"no notes": func(t *testing.T, assets string) { writeFile(t, filepath.Join(assets, "../notes.md"), "") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			assets := filepath.Join(dir, "release", "assets")
			if err := os.MkdirAll(assets, 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "release", "notes.md"), "notes\n")
			sums := ""
			for _, file := range []string{"a.zip", "b.deb"} {
				writeFile(t, filepath.Join(assets, file), file)
				sums += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(file)), file)
			}
			writeFile(t, filepath.Join(assets, "checksums.txt"), sums)
			if change != nil {
				change(t, assets)
			}
			out, err := runReleaseStep(t, "Check the files against their checksums", dir)
			if (err == nil) != (change == nil) {
				t.Errorf("passed = %v, want %v:\n%s", err == nil, change == nil, out)
			}
		})
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
