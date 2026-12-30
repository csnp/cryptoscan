// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// printedSubject runs cryptoscan with args and returns metadata.component of
// the CBOM it prints, and all of the output.
func printedSubject(t *testing.T, args ...string) (map[string]any, string) {
	t.Helper()
	resetPipelineFlags(t)
	command := "cryptoscan " + strings.Join(args, " ")
	out, err := executeRoot(t, args...)
	if err != nil {
		t.Fatalf("%s: %v\n%s", command, err, out)
	}
	var bom struct {
		Metadata struct {
			Component map[string]any `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatalf("%s does not print a CBOM and nothing else: %v\n%s", command, err, out)
	}
	return bom.Metadata.Component, out
}

// cbomCommands are the two commands that write a CBOM, less the target.
var cbomCommands = [][]string{{"cbom"}, {"scan", "--format", "cbom"}}

// withTarget returns the arguments of command followed by target.
func withTarget(command []string, target string) []string {
	return append(append([]string{}, command...), target)
}

// The CBOM names the folder that was scanned. The name is the same from both
// commands, however the folder is given and wherever the command runs.
func TestCbomNamesTheScannedFolder(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "payments")
	writeReviewedTree(t, dir, reviewedApp)
	inside := filepath.Join(dir, "src")
	want := map[string]any{"type": "application", "bom-ref": "scan-target", "name": "payments"}

	for _, command := range cbomCommands {
		for _, tt := range []struct{ from, wd, target string }{
			{"the folder", dir, "."},
			{"the folder, with a slash", dir, "./"},
			{"the folder, through another", dir, "src/.."},
			{"a folder in it", inside, ".."},
			{"a folder in it, by the full path", inside, dir},
			{"the folder above", parent, "payments"},
			{"the folder above, with a slash", parent, "payments/"},
			{"the folder above, through another", parent, "./payments/src/.."},
			{"elsewhere, by the full path", t.TempDir(), dir},
		} {
			t.Run(strings.Join(command, " ")+" from "+tt.from, func(t *testing.T) {
				chdirForTest(t, tt.wd)
				if got, _ := printedSubject(t, withTarget(command, tt.target)...); !reflect.DeepEqual(got, want) {
					t.Errorf("target %q: metadata.component = %v, want %v", tt.target, got, want)
				}
			})
		}
	}
}

// A scan of one file names the file, and a scan of a repository names the URL
// it was cloned from without the user name and password in it. The folder of
// the clone, which is gone when the scan ends, is not named.
func TestCbomNamesTheScannedFileOrRepository(t *testing.T) {
	isolateGit(t)
	url, user, password := userinfoTarget()
	cloneLocally(t, url)
	dir := t.TempDir()
	writeReviewedTree(t, dir, reviewedApp)

	for _, command := range cbomCommands {
		for _, tt := range []struct{ target, kind, name string }{
			{filepath.Join(dir, "src", "app.py"), "file", "app.py"},
			{url, "application", shownUserinfoTarget},
		} {
			t.Run(strings.Join(command, " ")+" "+tt.name, func(t *testing.T) {
				got, out := printedSubject(t, withTarget(command, tt.target)...)
				want := map[string]any{"type": tt.kind, "bom-ref": "scan-target", "name": tt.name}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("metadata.component = %v, want %v", got, want)
				}
				assertHoldsNone(t, "the CBOM", out, user, password)
			})
		}
	}
}

// A folder in which nothing was found has no migration score to report. The
// CBOM leaves the score out instead of writing 0.0 and CRITICAL.
func TestCbomOfAFolderWithNoFindingsHasNoScore(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.py"), []byte("print('hello')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, command := range cbomCommands {
		got, out := printedSubject(t, withTarget(command, dir)...)
		if got["name"] != filepath.Base(dir) {
			t.Errorf("%s: metadata.component.name = %v, want %q", strings.Join(command, " "), got["name"], filepath.Base(dir))
		}
		assertHoldsNone(t, "the CBOM", out, "migrationReadiness", "CRITICAL")
	}
}
