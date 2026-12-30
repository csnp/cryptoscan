// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// filesOfKind holds files that the scanner leaves out for their names, by the
// kind each of them is counted as.
var filesOfKind = map[string][]string{
	"documentation or text": {
		"README", "README.md", "notes.txt", "guide.rst", "LICENSE", "LICENSE.txt", "CHANGELOG", "CONTRIBUTING.md",
		"docs/app.py", "sub/doc/app.py", "documentation/app.go", "wiki/app.js",
	},
	"binary file":             {"logo.png", "lib/app.jar", "app.dat", "report.pdf", "app.pyc"},
	"source map":              {"app.js.map", "site.css.map", "app.map"},
	"lock file":               {"yarn.lock", "package-lock.json", "sub/poetry.lock", "flake.lock", "sub/Podfile.lock"},
	"backup or disabled copy": {"app.py.bak", "app.py.orig", "app.py.old", "test.py.disabled"},
	"package metadata":        {"PKG-INFO", "sub/METADATA"},
}

// inKindOrder returns counts in the order that reports give the kinds.
func inKindOrder(counts map[string]int) []SkippedKind {
	kinds := []SkippedKind{}
	for _, kind := range []string{
		"documentation or text", "binary file", "source map", "lock file", "backup or disabled copy", "package metadata",
	} {
		if n := counts[kind]; n > 0 {
			kinds = append(kinds, SkippedKind{Kind: kind, Files: n})
		}
	}
	return kinds
}

// A file that the scan leaves out for its name was in no list and in no count,
// so a report on a directory of such files read as a clean one. They are
// counted by kind, with the default patterns that the commands pass.
func TestLeftOutFilesAreCountedByKind(t *testing.T) {
	tree, counts := t.TempDir(), map[string]int{}
	writeFixture(t, filepath.Join(tree, "src", "app.py"), md5Source)
	for kind, names := range filesOfKind {
		for _, name := range names {
			alone := t.TempDir()
			writeFixture(t, filepath.Join(alone, name), md5Source)
			results := scanWithConfig(t, Config{Target: alone, DefaultExcludes: DefaultExcludeGlobs})
			if want := []SkippedKind{{Kind: kind, Files: 1}}; !reflect.DeepEqual(results.SkippedKinds, want) || results.FilesScanned != 0 {
				t.Errorf("%s: SkippedKinds = %+v and %d files scanned, want %+v and 0",
					name, results.SkippedKinds, results.FilesScanned, want)
			}

			writeFixture(t, filepath.Join(tree, name), md5Source)
			counts[kind]++
		}
	}
	results := scanWithConfig(t, Config{Target: tree, DefaultExcludes: DefaultExcludeGlobs})
	if want := inKindOrder(counts); !reflect.DeepEqual(results.SkippedKinds, want) || results.FilesScanned != 1 {
		t.Errorf("SkippedKinds = %+v and %d files scanned, want %+v and 1", results.SkippedKinds, results.FilesScanned, want)
	}
}

// JSON always carries the array, so that a reader can tell a scan that left
// nothing out from a report of an earlier release.
func TestSkippedKindsAreAlwaysWritten(t *testing.T) {
	for name, want := range map[string]string{
		"app.py":    `"skippedKinds":[]`,
		"yarn.lock": `"skippedKinds":[{"kind":"lock file","files":1}]`,
	} {
		dir := t.TempDir()
		writeTestFile(t, dir, name, "x = 1\n")
		data, err := json.Marshal(scanTarget(t, dir))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), want) {
			t.Errorf("a scan of %s: want %s in %s", name, want, data)
		}
	}
}

// What the user's own patterns leave out is what the user asked for, so it is
// not counted. A file that ignore.files names as well is counted by its kind,
// since the scan leaves it out without the config file too.
func TestKindsCountWhatTheUsersPatternsAdmit(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"app.py", "README.md", "yarn.lock", "flake.lock",
		"docs/app.py", "docs/logo.png", "src/README.md", "src/logo.png",
	} {
		writeFixture(t, filepath.Join(dir, name), md5Source)
	}
	all := map[string]int{"documentation or text": 3, "binary file": 2, "lock file": 2}
	for name, tt := range map[string]struct {
		cfg  Config
		want map[string]int
	}{
		"no pattern":            {Config{}, all},
		"--include src/*":       {Config{IncludeGlobs: []string{"src/*"}}, map[string]int{"documentation or text": 1, "binary file": 1}},
		"--include *.lock":      {Config{IncludeGlobs: []string{"*.lock"}}, map[string]int{"lock file": 2}},
		"--exclude docs/*":      {Config{ExcludeGlobs: []string{"docs/*"}}, map[string]int{"documentation or text": 2, "binary file": 1, "lock file": 2}},
		"--exclude flake.lock":  {Config{ExcludeGlobs: []string{"flake.lock"}}, map[string]int{"documentation or text": 3, "binary file": 2, "lock file": 1}},
		"--exclude all of them": {Config{ExcludeGlobs: []string{"*.md", "*.png", "*.lock", "docs/*"}}, map[string]int{}},
		"ignore.files":          {Config{ConfigFile: &ConfigFileRules{IgnoreFiles: []string{"*.md", "*.png", "*.lock"}}}, all},
		"IncludeDocs":           {Config{IncludeDocs: true}, map[string]int{"binary file": 2, "lock file": 2}},
	} {
		tt.cfg.Target, tt.cfg.DefaultExcludes = dir, DefaultExcludeGlobs
		results := scanWithConfig(t, tt.cfg)
		if want := inKindOrder(tt.want); !reflect.DeepEqual(results.SkippedKinds, want) {
			t.Errorf("%s: SkippedKinds = %+v, want %+v", name, results.SkippedKinds, want)
		}
		if results.Config != nil && results.Config.PathsSkipped != (ConfigPathsSkipped{}) {
			t.Errorf("%s: the config file is said to keep out %+v, want nothing", name, results.Config.PathsSkipped)
		}
	}
}

// A target that is one file is listed as not analyzed when its name leaves it
// out, for the kind that a scan of its directory counts it under, and is not
// counted as well.
func TestTargetIsNotCountedByKind(t *testing.T) {
	for kind, names := range filesOfKind {
		for _, name := range names {
			if strings.Contains(name, "/") {
				continue // what leaves some of these out is the directory
			}
			target := writeTestFile(t, t.TempDir(), name, md5Source)
			results := scanWithConfig(t, Config{Target: target, DefaultExcludes: DefaultExcludeGlobs})
			want := []UnanalyzedFile{{File: target, Reason: "files of this kind are not scanned: " + kind}}
			if len(results.SkippedKinds) != 0 || !reflect.DeepEqual(results.UnanalyzedFiles, want) {
				t.Errorf("%s: SkippedKinds = %+v and UnanalyzedFiles = %+v, want none and %+v",
					name, results.SkippedKinds, results.UnanalyzedFiles, want)
			}
		}
	}

	// The user's patterns are compared with its name, so one that names the
	// directory it is in neither accepts that it is not scanned nor admits it.
	target := filepath.Join(t.TempDir(), "private", "README.md")
	writeFixture(t, target, md5Source)
	for name, tt := range map[string]struct {
		cfg    Config
		listed int
	}{
		"--exclude private": {Config{ExcludeGlobs: []string{"private"}}, 1},
		"--include private": {Config{IncludeGlobs: []string{"private"}}, 0},
	} {
		tt.cfg.Target = target
		if results := scanWithConfig(t, tt.cfg); len(results.UnanalyzedFiles) != tt.listed {
			t.Errorf("private/README.md with %s: UnanalyzedFiles = %+v, want %d", name, results.UnanalyzedFiles, tt.listed)
		}
	}
}

// A default pattern such as "*.lock" also names a directory called x.lock. The
// walk leaves that directory out as a whole. With IncludeSkipped it does not,
// and then the files in it go by their own names, as the report's hint says.
func TestDefaultFilePatternSparesDirectories(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"x.lock/app.py", "x.lock/deep/b.py", "x.lock/flake.lock",
		"y.min.js/app.py", "y.min.js/flake.lock", "y.min.js/site.min.js",
	} {
		writeFixture(t, filepath.Join(dir, name), md5Source)
	}

	cfg := Config{Target: dir, DefaultExcludes: DefaultExcludeGlobs}
	results := scanWithConfig(t, cfg)
	wantDirs := SkippedDirectories{
		Files:       6,
		Directories: 2,
		Rules:       []string{"*.lock", "*.min.js"},
		Paths:       []string{"x.lock", "y.min.js"},
	}
	if !reflect.DeepEqual(results.Skipped, wantDirs) || results.FilesScanned != 0 || len(results.SkippedKinds) != 0 {
		t.Errorf("Skipped = %+v, SkippedKinds = %+v and %d files scanned, want %+v, none and 0",
			results.Skipped, results.SkippedKinds, results.FilesScanned, wantDirs)
	}

	cfg.IncludeSkipped = true
	results = scanWithConfig(t, cfg)
	wantKinds := []SkippedKind{{Kind: "lock file", Files: 2}}
	if results.FilesScanned != 3 || !reflect.DeepEqual(results.SkippedKinds, wantKinds) || len(results.SkippedFiles) != 1 {
		t.Errorf("IncludeSkipped: %d files scanned with findings in %q, SkippedKinds = %+v and SkippedFiles = %+v; want the 3 of source, %+v and site.min.js",
			results.FilesScanned, md5Files(results), results.SkippedKinds, results.SkippedFiles, wantKinds)
	}
}

// A program that calls the scanner can pass default patterns of its own. The
// files they name are counted under the pattern, after the scanner's kinds. A
// pattern with a path in it is compared with the path, not with the name.
func TestCallersDefaultPatternIsCounted(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"app.py", "z_gen.py", "a.pb.go", "src/b.pb.go", "PKG-INFO", "src/api.gen.py", "lib/api.gen.py",
	} {
		writeFixture(t, filepath.Join(dir, name), md5Source)
	}
	results := scanWithConfig(t, Config{Target: dir, DefaultExcludes: []string{"*_gen.py", "*.pb.go", "src/*.gen.py"}})
	want := []SkippedKind{
		{Kind: "package metadata", Files: 1},
		{Kind: "the name matches *.pb.go", Files: 2},
		{Kind: "the name matches *_gen.py", Files: 1},
		{Kind: "the name matches src/*.gen.py", Files: 1},
	}
	if !reflect.DeepEqual(results.SkippedKinds, want) || results.FilesScanned != 2 {
		t.Errorf("SkippedKinds = %+v and %d files scanned, want %+v and 2", results.SkippedKinds, results.FilesScanned, want)
	}
}

// What a report can say of a file. The last two are in no count: the user
// asked for the first, and of the second the report counts the directory.
const (
	isScanned   = "scanned"
	isSkipped   = "listed as skipped"
	isUnread    = "listed as not analyzed"
	isOfAKind   = "counted by kind"
	isIgnored   = "kept out by the config file"
	inSkipped   = "in a directory that a default rule leaves out"
	isTheUsers  = "left out by a pattern or the depth limit on the command line"
	isInIgnored = "in a directory that the config file keeps out"
)

// outcomes counts the files that a report accounts for.
func outcomes(results *Results) map[string]int {
	counts := map[string]int{}
	add := func(outcome string, files int) {
		if files > 0 {
			counts[outcome] += files
		}
	}
	add(isScanned, results.FilesScanned)
	add(isSkipped, len(results.SkippedFiles))
	add(isUnread, len(results.UnanalyzedFiles))
	add(inSkipped, results.Skipped.Files)
	for _, kind := range results.SkippedKinds {
		add(isOfAKind, kind.Files)
	}
	if results.Config != nil {
		add(isIgnored, results.Config.PathsSkipped.Files)
	}
	return counts
}

// Every file in the scanned directory has one outcome, so the numbers in a
// report add up to the files in the directory, without those that the command
// line leaves out. Each file is first scanned alone, to show that it is in one
// count and in no other.
func TestEveryFileHasOneOutcome(t *testing.T) {
	type entry struct{ content, outcome string }
	files := map[string]entry{
		"app.py":              {md5Source, isScanned},
		"empty.py":            {"", isScanned},
		"data.yaml":           {"a: 1\n", isScanned},
		"plain":               {"x\n", isScanned},
		"go.mod":              {"module example.com/app\n", isScanned},
		"Build/app.py":        {md5Source, isScanned},
		"src/main.go":         {"package main\n", isScanned},
		"src/license.py":      {md5Source, isScanned},
		"src/api-docs/app.py": {md5Source, isScanned}, // its findings are withheld

		"app.min.js":     {"var a = 1;\n", isSkipped},
		"license.min.js": {"var a = 1;\n", isSkipped},
		"src/bundle.js":  {bundledLine() + "\n", isSkipped},
		"build.gradle":   {"plugins { id 'java' }\n", isSkipped},
		"events.py":      {"", isSkipped}, // a named pipe

		"package.json": {"{", isUnread},
		"locked.py":    {md5Source, isUnread}, // no permission to read it

		"docs/app.min.js":     {"var a = 1;\n", isOfAKind},
		"docs/generated.py":   {md5Source, isOfAKind},
		"src/api-docs/README": {md5Source, isOfAKind},

		"generated.py":     {md5Source, isIgnored},
		"src/generated.py": {md5Source, isIgnored},
		"ignored/app.py":   {md5Source, isInIgnored},
		"ignored/logo.png": {md5Source, isInIgnored},

		"vendor/app.py":              {md5Source, inSkipped},
		"vendor/logo.png":            {md5Source, inSkipped},
		"vendor/testdata/app.min.js": {"var a = 1;\n", inSkipped},
		"node_modules/a/index.js":    {md5Source, inSkipped},
		".git/config":                {"x\n", inSkipped},
		"src/testdata/generated.py":  {md5Source, inSkipped},
		"src/standalone/lib/a.bak":   {md5Source, inSkipped},

		"test/app.py":          {md5Source, isTheUsers},
		"test/logo.png":        {md5Source, isTheUsers},
		"a_test.py":            {md5Source, isTheUsers},
		"a_test.min.js":        {"var a = 1;\n", isTheUsers},
		"docs/a_test.md":       {md5Source, isTheUsers},
		"vendor/a_test.py":     {md5Source, isTheUsers},
		"src/a/b/c/deep.py":    {md5Source, isTheUsers},
		"src/a/b/c/deep.txt":   {md5Source, isTheUsers},
		"vendor/a/b/c/deep.py": {md5Source, isTheUsers},
	}
	for _, names := range filesOfKind {
		for _, name := range names {
			files[name] = entry{md5Source, isOfAKind}
		}
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		delete(files, "locked.py") // this user reads it all the same
	}
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		delete(files, "events.py")
	}
	write := func(dir, name string) {
		path := filepath.Join(dir, name)
		if name == "events.py" {
			if err := exec.Command(mkfifo, path).Run(); err != nil {
				t.Fatal(err)
			}
			return
		}
		writeFixture(t, path, files[name].content)
		if name == "locked.py" {
			lock(t, path)
		}
	}

	// The depth limit keeps the scan out of src/a/b/c. A default rule leaves
	// out vendor, whether or not the config file names it.
	settings := func(dir string) Config {
		return Config{
			Target:          dir,
			DefaultExcludes: DefaultExcludeGlobs,
			ExcludeGlobs:    []string{"test/*", "*_test.*"},
			MaxDepth:        4,
			ConfigFile:      &ConfigFileRules{IgnoreFiles: []string{"generated.py", "ignored/*", "vendor/*"}},
		}
	}
	tree, total := t.TempDir(), map[string]int{}
	for name, file := range files {
		alone, want := t.TempDir(), map[string]int{}
		write(alone, name)
		write(tree, name)
		if file.outcome != isTheUsers && file.outcome != isInIgnored {
			want[file.outcome] = 1
			total[file.outcome]++
		}
		if got := outcomes(scanInTime(t, settings(alone))); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, which is %s: %v, want %v", name, file.outcome, got, want)
		}
	}
	if got := outcomes(scanInTime(t, settings(tree))); !reflect.DeepEqual(got, total) {
		t.Errorf("all of them: %v, want %v", got, total)
	}

	// The same sum under mixes of the settings that apply to names. A file that
	// the command line leaves out is in no count, and neither is one in a
	// directory that only the config file keeps out. Every fifth of the 288
	// mixes holds each combination of the patterns and the two flags, and each
	// pair of settings.
	inTree := 0
	if err := filepath.WalkDir(tree, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			inTree++
		}
		return err
	}); err != nil || inTree != len(files) {
		t.Fatalf("%d files in the directory (error %v), want %d", inTree, err, len(files))
	}
	names := func(pattern, file string) bool {
		if dir, isDir := strings.CutSuffix(pattern, "*"); isDir {
			return strings.HasPrefix(file, dir)
		}
		return strings.HasSuffix(file, strings.TrimPrefix(pattern, "*"))
	}
	for mix := 0; mix < 288; mix += 5 {
		include := []string{"", "*.py", "src/*"}[mix%3]
		exclude := []string{"", "*.py", "vendor/*"}[mix/3%3]
		cfg := Config{Target: tree, IncludeDocs: mix/9%2 == 1, IncludeSkipped: mix/18%2 == 1}
		if include != "" {
			cfg.IncludeGlobs = []string{include}
		}
		if exclude != "" {
			cfg.ExcludeGlobs = []string{exclude}
		}
		if mix/36%2 == 1 {
			cfg.MaxDepth = 2
		}
		if mix/72%2 == 1 {
			cfg.DefaultExcludes = DefaultExcludeGlobs
		}
		if mix/144%2 == 1 {
			cfg.ConfigFile = &ConfigFileRules{IgnoreFiles: []string{"ignored/*", "node_modules/*", "*.go", "app.py", "*.lock"}}
		}

		want, got := 0, 0
		for file := range files {
			switch {
			case include != "" && !names(include, file), exclude != "" && names(exclude, file):
			case cfg.MaxDepth > 0 && strings.Count(file, "/") >= cfg.MaxDepth:
			case cfg.ConfigFile != nil && names("ignored/*", file):
			case cfg.ConfigFile != nil && cfg.IncludeSkipped && names("node_modules/*", file):
			default:
				want++
			}
		}
		counts := outcomes(scanInTime(t, cfg))
		for _, n := range counts {
			got += n
		}
		if got != want {
			t.Errorf("--include %q --exclude %q, IncludeDocs %v, IncludeSkipped %v, depth limit %d, %d default patterns, config file %v: %v add up to %d, want %d",
				include, exclude, cfg.IncludeDocs, cfg.IncludeSkipped, cfg.MaxDepth, len(cfg.DefaultExcludes), cfg.ConfigFile != nil, counts, got, want)
		}
	}
}

// The scan does not enter a directory that a default rule leaves out, and
// counts the files in it. One that could not be listed counted as empty, so
// the report said nothing of it. It is named, and it does not count as a
// directory that the scan was asked to read.
func TestUnlistedSkippedDirectoryIsNamed(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"app.py", "testdata/a.py", "vendor/a.py", "node_modules/a/index.js", "node_modules/a/private/b.js"} {
		writeFixture(t, filepath.Join(dir, name), md5Source)
	}
	lock(t, filepath.Join(dir, "vendor"))
	lock(t, filepath.Join(dir, "node_modules", "a", "private"))

	cfg := Config{Target: dir, DefaultExcludes: DefaultExcludeGlobs}
	results := scanWithConfig(t, cfg)
	want := SkippedDirectories{
		Files:       2,
		Directories: 3,
		Rules:       []string{"node_modules", "testdata", "vendor"},
		Paths:       []string{"node_modules", "testdata", "vendor"},
		Uncounted:   []string{"node_modules/a/private", "vendor"},
	}
	if !reflect.DeepEqual(results.Skipped, want) || len(results.UnanalyzedFiles) != 0 {
		t.Errorf("Skipped = %+v and UnanalyzedFiles = %+v, want %+v and none", results.Skipped, results.UnanalyzedFiles, want)
	}
	data, err := json.Marshal(results.Skipped)
	if inJSON := `"uncounted":["node_modules/a/private","vendor"]`; err != nil || !strings.Contains(string(data), inJSON) {
		t.Errorf("the JSON of it is %s (error %v), want %s in it", data, err, inJSON)
	}

	// A pattern of the user's accepts that a directory is not scanned.
	cfg.ExcludeGlobs = []string{"vendor", "private"}
	want = SkippedDirectories{
		Files:       2,
		Directories: 2,
		Rules:       []string{"node_modules", "testdata"},
		Paths:       []string{"node_modules", "testdata"},
	}
	if results := scanWithConfig(t, cfg); !reflect.DeepEqual(results.Skipped, want) {
		t.Errorf("--exclude vendor,private: Skipped = %+v, want %+v", results.Skipped, want)
	}

	// Patterns that leave out every file seen say nothing of those not seen.
	cfg.ExcludeGlobs = []string{"vendor", "testdata", "*.js"}
	want = SkippedDirectories{
		Directories: 1,
		Rules:       []string{"node_modules"},
		Paths:       []string{"node_modules"},
		Uncounted:   []string{"node_modules/a/private"},
	}
	if results := scanWithConfig(t, cfg); !reflect.DeepEqual(results.Skipped, want) {
		t.Errorf("--exclude vendor,testdata,*.js: Skipped = %+v, want %+v", results.Skipped, want)
	}

	// With IncludeSkipped the scan was asked to read them.
	results = scanWithConfig(t, Config{Target: dir, DefaultExcludes: DefaultExcludeGlobs, IncludeSkipped: true})
	if len(results.Skipped.Uncounted) != 0 || len(results.UnanalyzedFiles) != 2 {
		t.Errorf("IncludeSkipped: Skipped = %+v and UnanalyzedFiles = %+v, want nothing and two directories",
			results.Skipped, results.UnanalyzedFiles)
	}

	// One that is deleted before its files are counted has none left.
	s := scannerIn(t, dir, dir)
	if files, unlisted, _ := s.countFiles(dir, filepath.Join(dir, "deleted")); files != 0 || len(unlisted) != 0 {
		t.Errorf("a deleted directory: %d files, and %q not listed, want neither", files, unlisted)
	}
}

// IncludeSkipped scans no file that a pattern of the user's leaves out, so the
// number of files in the directories left out by default is without them.
func TestSkippedDirectoriesFollowPatterns(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"src/app.py", "src/testdata/a.py", "src/testdata/b.js", "vendor/a.py", "examples/a_test.py"} {
		writeFixture(t, filepath.Join(dir, name), md5Source)
	}
	testdata := func(files int) SkippedDirectories {
		return SkippedDirectories{Files: files, Directories: 1, Rules: []string{"testdata"}, Paths: []string{"src/testdata"}}
	}
	for name, tt := range map[string]struct {
		cfg  Config
		want SkippedDirectories
	}{
		"no pattern": {Config{}, SkippedDirectories{
			Files:       4,
			Directories: 3,
			Rules:       []string{"examples", "testdata", "vendor"},
			Paths:       []string{"examples", "src/testdata", "vendor"},
		}},
		"--include src/*":          {Config{IncludeGlobs: []string{"src/*"}}, testdata(2)},
		"--include *.js":           {Config{IncludeGlobs: []string{"*.js"}}, testdata(1)},
		"--exclude a.py,*_test.py": {Config{ExcludeGlobs: []string{"a.py", "*_test.py"}}, testdata(1)},
		"--include app.py":         {Config{IncludeGlobs: []string{"app.py"}}, SkippedDirectories{Rules: []string{}, Paths: []string{}}},
	} {
		tt.cfg.Target, tt.cfg.DefaultExcludes = dir, DefaultExcludeGlobs
		results := scanWithConfig(t, tt.cfg)
		if !reflect.DeepEqual(results.Skipped, tt.want) {
			t.Errorf("%s: Skipped = %+v, want %+v", name, results.Skipped, tt.want)
		}
		tt.cfg.IncludeSkipped = true
		if all := scanWithConfig(t, tt.cfg); all.FilesScanned != results.FilesScanned+tt.want.Files {
			t.Errorf("%s: %d files scanned, and %d with IncludeSkipped, want %d more",
				name, results.FilesScanned, all.FilesScanned, tt.want.Files)
		}
	}

	// An empty directory is recorded, with no file in it, unless the user's
	// pattern names it.
	empty := t.TempDir()
	for _, name := range []string{"testdata", "vendor"} {
		if err := os.Mkdir(filepath.Join(empty, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{Target: empty, DefaultExcludes: DefaultExcludeGlobs}
	want := SkippedDirectories{Directories: 2, Rules: []string{"testdata", "vendor"}, Paths: []string{"testdata", "vendor"}}
	if got := scanWithConfig(t, cfg).Skipped; !reflect.DeepEqual(got, want) {
		t.Errorf("empty directories: Skipped = %+v, want %+v", got, want)
	}
	cfg.ExcludeGlobs = []string{"testdata", "vendor/*"}
	want = SkippedDirectories{Rules: []string{}, Paths: []string{}}
	if got := scanWithConfig(t, cfg).Skipped; !reflect.DeepEqual(got, want) {
		t.Errorf("empty directories that --exclude names: Skipped = %+v, want %+v", got, want)
	}
}
