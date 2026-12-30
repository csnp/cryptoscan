// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/csnp/cryptoscan/pkg/scanner"
	"github.com/csnp/cryptoscan/pkg/types"
)

// subjectComponent is the whole of metadata.component for a subject called
// name, decoded from JSON. It has no version, which a scan does not know, and
// no description.
func subjectComponent(name string) map[string]any {
	return map[string]any{"type": "application", "bom-ref": "scan-target", "name": name}
}

// cbomMetadataOf returns the metadata of the CBOM for results, read with the
// names CycloneDX gives the fields rather than with the reporter's own types.
func cbomMetadataOf(t *testing.T, results *scanner.Results) map[string]any {
	t.Helper()
	var bom struct {
		Metadata map[string]any `json:"metadata"`
	}
	decode(t, generate(t, NewCBOMReporter(), results), &bom)
	return bom.Metadata
}

// CycloneDX defines metadata.component as the component the BOM describes. Up
// to release 1.5.0 it held the migration readiness score; now it names what was
// scanned. The name is never the path that leads there, which would show how
// the machine that ran the scan is laid out.
func TestCBOMNamesTheScannedSubject(t *testing.T) {
	tests := []struct {
		name   string
		target string // the target as it was given
		root   string // the directory the scan walked; none for a repository
		want   string
	}{
		{"folder", "payments", "/home/dev/payments", "payments"},
		{"folder inside another", "services/payments", "/home/dev/services/payments", "payments"},
		{"folder with a slash after it", "payments/", "/home/dev/payments", "payments"},
		{"folder with a dot after it", "payments/.", "/home/dev/payments", "payments"},
		{"folder by its absolute path", "/home/dev/payments", "/home/dev/payments", "payments"},
		{"folder reached through one inside it", "payments/src/..", "/home/dev/payments", "payments"},
		{"folder whose name starts with a dot", ".payments", "/home/dev/.payments", ".payments"},
		{"folder whose name starts with two dots", "..payments", "/home/dev/..payments", "..payments"},
		{"folder whose name holds an @", "git/@payments", "/home/dev/git/@payments", "@payments"},

		{"file", "keys.py", "/home/dev/payments", "keys.py"},
		{"file in a folder", "payments/keys.py", "/home/dev/payments", "keys.py"},
		{"file by its absolute path", "/home/dev/payments/keys.py", "/home/dev/payments", "keys.py"},
		{"file with a dot after it", "payments/keys.py/.", "/home/dev/payments", "keys.py"},
		{"standard input", "/dev/stdin", "/dev", "stdin"},

		{"working directory", ".", "/home/dev/payments", "payments"},
		{"working directory with a slash", "./", "/home/dev/payments", "payments"},
		{"working directory reached through a folder", "src/..", "/home/dev/payments", "payments"},
		{"working directory as an empty target", "", "/home/dev/payments", "payments"},
		{"folder above", "..", "/home/dev/payments", "payments"},
		{"folder two above", "../..", "/home/dev/payments", "payments"},

		{"root directory", "/", "/", "/"},
		{"root directory as the working directory", ".", "/", "/"},

		{"repository", "https://example.com/team/payments.git", "", "https://example.com/team/payments.git"},
		{"repository over http", "http://192.0.2.10:8080/payments", "", "http://192.0.2.10:8080/payments"},
		{"repository in the user@host:path form", "git@example.com:team/payments.git", "", "git@example.com:team/payments.git"},
		{"repository in that form with a number sign", "git@example.com:team/c#-lib.git", "", "git@example.com:team/c#-lib.git"},
		{"repository with a query", "https://example.com/team/payments.git?ref=v2&depth=1", "", "https://example.com/team/payments.git"},
		{"repository with a fragment", "https://example.com/team/payments.git#readme", "", "https://example.com/team/payments.git"},
		{"repository with both", "http://192.0.2.10:8080/payments?ref=v2#readme", "", "http://192.0.2.10:8080/payments"},
		{"folder whose name holds a question mark", "what?", "/home/dev/what?", "what?"},
		{"folder whose name holds a number sign", "c#", "/home/dev/c#", "c#"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cbomMetadataOf(t, &scanner.Results{
				ScanTarget:     tt.target,
				ScanRoot:       tt.root,
				MigrationScore: &types.MigrationScore{Score: 37.5, Level: "CRITICAL"},
			})["component"]
			if want := subjectComponent(tt.want); !reflect.DeepEqual(got, any(want)) {
				t.Errorf("target %q: metadata.component = %v, want %v", tt.target, got, want)
			}
		})
	}
}

// CycloneDX has a type for a computer file, and asks for "application" only
// where no more specific type fits.
func TestCBOMSubjectOfASingleFileIsAFile(t *testing.T) {
	for _, tt := range []struct {
		name   string
		target string
		isFile bool
		want   string
	}{
		{"file", "payments/keys.py", true, "file"},
		{"folder", "payments", false, "application"},
		{"repository", "https://example.com/team/payments.git", false, "application"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			component, _ := cbomMetadataOf(t, &scanner.Results{
				ScanTarget:   tt.target,
				TargetIsFile: tt.isFile,
			})["component"].(map[string]any)
			if got := component["type"]; got != tt.want {
				t.Errorf("target %q: metadata.component.type = %v, want %q", tt.target, got, tt.want)
			}
		})
	}
}

// A file or folder below the scanned folder can have a name that starts with
// two dots. Its location is still given from the scanned folder.
func TestCBOMLocationBelowANameThatStartsWithTwoDots(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"..keys.py", "..conf/keys.py", "src/..keys.py"} {
		if got := relativeLocation(root, filepath.Join(root, filepath.FromSlash(name))); got != name {
			t.Errorf("location of %s = %q, want %q", name, got, name)
		}
	}
}

// A program that uses the scanner without the command can leave out the
// directory the scan walked, or the target. A target that ends in no name is
// then read from the working directory, as the command reads it. Results that
// record neither do not say what was scanned, and no component is written for
// them rather than one named after the working directory.
func TestCBOMSubjectOfResultsThatRecordLess(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		in   scanner.Results
		want any
	}{
		{"target alone", scanner.Results{ScanTarget: "/home/dev/payments"}, subjectComponent("payments")},
		{"working directory alone", scanner.Results{ScanTarget: "."}, subjectComponent(filepath.Base(wd))},
		{"working directory, relative root", scanner.Results{ScanTarget: ".", ScanRoot: "."}, subjectComponent(filepath.Base(wd))},
		{"folder above alone", scanner.Results{ScanTarget: ".."}, subjectComponent(filepath.Base(filepath.Dir(wd)))},
		{"root alone", scanner.Results{ScanRoot: "/home/dev/payments"}, subjectComponent("payments")},
		{"neither", scanner.Results{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cbomMetadataOf(t, &tt.in)["component"]; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("metadata.component = %v, want %v", got, tt.want)
			}
		})
	}
}

// A program can run in a directory that its user is not allowed to enter. A
// target read from there names nothing, and no component is written for it.
func TestCBOMSubjectInAWorkingDirectoryThatCannotBeRead(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "cbom-subject-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatal(err)
		}
		os.RemoveAll(dir)
	})
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Getwd(); err == nil {
		t.Skip("this user can read a directory whatever its permissions are")
	}

	if got := cbomMetadataOf(t, &scanner.Results{ScanTarget: "."})["component"]; got != nil {
		t.Errorf("metadata.component = %v, want none", got)
	}
	want := subjectComponent("payments")
	if got := cbomMetadataOf(t, &scanner.Results{ScanTarget: ".", ScanRoot: "/home/dev/payments"})["component"]; !reflect.DeepEqual(got, any(want)) {
		t.Errorf("with the scanned directory recorded, metadata.component = %v, want %v", got, want)
	}
}

// Each Windows drive has a root directory of its own, called by the drive. The
// root of a network share is called by the share, without the server.
func TestRootNameOfEachVolume(t *testing.T) {
	for volume, want := range map[string]string{
		"":                   "/",
		`C:`:                 "C:",
		`\\?\C:`:             "C:",
		`\\server\projects`:  "projects",
		`//server/projects`:  "projects",
		`\\?\UNC\server\dev`: "dev",
	} {
		if got := rootName(volume); got != want {
			t.Errorf("rootName(%q) = %q, want %q", volume, got, want)
		}
	}
}

// The migration readiness score, which metadata.component held as a sentence,
// is written as two properties. A score of zero is a score when findings were
// counted for it. Results with no score, or with nothing to score, get no
// properties, since "0.0" and "CRITICAL" would read as a measured result.
func TestCBOMWritesTheMigrationScoreAsProperties(t *testing.T) {
	for _, tt := range []struct {
		score float64
		level string
		want  string
	}{
		{37.5, "CRITICAL", "37.5"},
		{0, "HIGH", "0.0"},
		{66.666, "MEDIUM", "66.7"},
		{100, "LOW", "100.0"},
	} {
		results := &scanner.Results{
			ScanTarget:     "payments",
			MigrationScore: &types.MigrationScore{Score: tt.score, Level: tt.level, TotalCount: 3},
		}
		want := []any{
			map[string]any{"name": "cryptoscan:migrationReadiness:score", "value": tt.want},
			map[string]any{"name": "cryptoscan:migrationReadiness:level", "value": tt.level},
		}
		if got := cbomMetadataOf(t, results)["properties"]; !reflect.DeepEqual(got, any(want)) {
			t.Errorf("score %v: metadata.properties = %v, want %v", tt.score, got, want)
		}
		out := generate(t, NewCBOMReporter(), results)
		for _, old := range []string{"Cryptographic Inventory Summary", "crypto-inventory-summary", "Migration Readiness:"} {
			if strings.Contains(out, old) {
				t.Errorf("score %v: the CBOM still holds %q", tt.score, old)
			}
		}
	}

	for name, score := range map[string]*types.MigrationScore{
		"without a migration score": nil,
		"with nothing to score":     {Score: 0, Level: "CRITICAL"},
	} {
		metadata := cbomMetadataOf(t, &scanner.Results{ScanTarget: "payments", MigrationScore: score})
		if properties, ok := metadata["properties"]; ok {
			t.Errorf("%s, metadata.properties = %v, want the key left out", name, properties)
		}
		if want := subjectComponent("payments"); !reflect.DeepEqual(metadata["component"], any(want)) {
			t.Errorf("%s, metadata.component = %v, want %v", name, metadata["component"], want)
		}
	}
}

// A file name can hold any byte but a slash and a zero byte. The CBOM stays
// JSON in UTF-8 whatever the subject is called; a byte that is no UTF-8 is
// written as U+FFFD, the replacement character.
func TestCBOMOfASubjectWithAnOddNameIsValidJSON(t *testing.T) {
	for _, tt := range []struct{ name, target, want string }{
		{"quotation mark", `pay"ments`, `pay"ments`},
		{"line break", "pay\nments", "pay\nments"},
		{"byte that is no UTF-8", "pay\xffments", "pay\ufffdments"},
		{"all three", "\"\n\xff", "\"\n\ufffd"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			results := &scanner.Results{ScanTarget: tt.target}
			out := generate(t, NewCBOMReporter(), results)
			if !json.Valid([]byte(out)) || !utf8.ValidString(out) {
				t.Fatalf("the CBOM is not JSON in UTF-8: %q", out)
			}
			want := subjectComponent(tt.want)
			if got := cbomMetadataOf(t, results)["component"]; !reflect.DeepEqual(got, any(want)) {
				t.Errorf("target %q: metadata.component = %#v, want %#v", tt.target, got, want)
			}
		})
	}
}
