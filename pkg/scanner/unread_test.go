// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
)

// lock takes every permission from the file or directory at path until the
// test ends. It skips the test for a user who can read it all the same, such
// as root.
func lock(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, info.Mode().Perm()) })
	if f, err := os.Open(path); err == nil {
		f.Close()
		t.Skip("this user can read what has no permissions")
	}
}

// scanInTime scans with cfg and fails the test when the scan has not ended
// after 10 seconds, as one that opens a named pipe nobody writes to has not.
func scanInTime(t *testing.T, cfg Config) *Results {
	t.Helper()
	cfg.MinSeverity = SeverityInfo
	done := make(chan *Results, 1)
	go func() {
		results, _ := New(cfg).Scan()
		done <- results
	}()
	select {
	case results := <-done:
		if results == nil {
			t.Fatalf("the scan of %s failed", cfg.Target)
		}
		return results
	case <-time.After(10 * time.Second):
		t.Fatalf("the scan of %s has not ended after 10 seconds", cfg.Target)
	}
	return nil
}

// md5Files returns the files the MD5 findings are in, in name order.
func md5Files(results *Results) []string {
	var files []string
	for _, f := range md5Findings(results) {
		files = append(files, f.File)
	}
	slices.Sort(files)
	return files
}

// A file the scanner cannot open is a gap in the report. The scan gave no
// finding for it and did not name it, so the report read as a clean one.
func TestUnreadableFileIsListedAsNotAnalyzed(t *testing.T) {
	for _, name := range []string{"app.py", "package.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			plain := writeTestFile(t, dir, "plain.py", md5Source)
			path := writeTestFile(t, dir, name, md5Source)
			lock(t, path)

			want := []UnanalyzedFile{{File: path, Reason: "could not be read: permission denied"}}
			results := scanTarget(t, dir)
			if !reflect.DeepEqual(results.UnanalyzedFiles, want) {
				t.Errorf("unanalyzedFiles = %+v, want %+v", results.UnanalyzedFiles, want)
			}
			if got := md5Files(results); !reflect.DeepEqual(got, []string{plain}) || results.FilesScanned != 1 {
				t.Errorf("MD5 findings in %v and %d files scanned, want the one in %s", got, results.FilesScanned, plain)
			}

			results = scanTarget(t, path)
			if !reflect.DeepEqual(results.UnanalyzedFiles, want) {
				t.Errorf("as the target: unanalyzedFiles = %+v, want %+v", results.UnanalyzedFiles, want)
			}
		})
	}
}

// The same holds for a directory the scanner cannot list: nothing in it was
// scanned, and nothing said so.
func TestUnreadableDirectoryIsListedAsNotAnalyzed(t *testing.T) {
	dir := t.TempDir()
	plain := writeTestFile(t, dir, "plain.py", md5Source)
	locked := filepath.Join(dir, "locked")
	writeFixture(t, filepath.Join(locked, "app.py"), md5Source)
	lock(t, locked)

	want := []UnanalyzedFile{{File: locked, Reason: "directory could not be read: permission denied"}}
	results := scanTarget(t, dir)
	if !reflect.DeepEqual(results.UnanalyzedFiles, want) {
		t.Errorf("unanalyzedFiles = %+v, want %+v", results.UnanalyzedFiles, want)
	}
	if got := md5Files(results); !reflect.DeepEqual(got, []string{plain}) || results.FilesScanned != 1 {
		t.Errorf("MD5 findings in %v and %d files scanned, want the one in %s", got, results.FilesScanned, plain)
	}

	results = scanTarget(t, locked)
	if !reflect.DeepEqual(results.UnanalyzedFiles, want) || results.FilesScanned != 0 {
		t.Errorf("as the target: unanalyzedFiles = %+v and %d files scanned, want %+v and 0",
			results.UnanalyzedFiles, results.FilesScanned, want)
	}
}

// What the scan would not have read is not a gap in it, so it is not listed.
func TestUnreadableEntriesTheRulesLeaveOutAreNotListed(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "plain.py", md5Source)
	file := writeTestFile(t, dir, "app.py", md5Source)
	locked := filepath.Join(dir, "locked")
	writeFixture(t, filepath.Join(locked, "app.py"), md5Source)
	installed := filepath.Join(dir, "node_modules")
	writeFixture(t, filepath.Join(installed, "app.py"), md5Source)
	lock(t, file)
	lock(t, locked)
	lock(t, installed)

	patterns := []string{"app.py", "locked"}
	for name, tt := range map[string]struct {
		cfg  Config
		want int
	}{
		"no rule of the user's": {Config{}, 2},
		"a depth limit":         {Config{MaxDepth: 1}, 1},
		"exclude patterns":      {Config{ExcludeGlobs: patterns}, 0},
		"ignore.files":          {Config{ConfigFile: &ConfigFileRules{IgnoreFiles: patterns}}, 0},
	} {
		tt.cfg.Target = dir
		if results := scanWithConfig(t, tt.cfg); len(results.UnanalyzedFiles) != tt.want {
			t.Errorf("%s: unanalyzedFiles = %+v, want %d entries", name, results.UnanalyzedFiles, tt.want)
		}
	}
}

// A file that opens can still fail to be read, as one on a network drive that
// went away does. A directory opens and fails to be read in the same way.
func TestReadErrorIsListedAsNotAnalyzed(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"app.py", "package.json"} {
		path := filepath.Join(dir, name)
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		s := New(Config{Target: dir})
		if err := s.scanFile(path); err != nil {
			t.Fatal(err)
		}
		if len(s.unanalyzed) != 1 || s.unanalyzed[0].File != path || s.unanalyzed[0].IsDirectory() ||
			!s.unanalyzed[0].IsUnread() || s.stats.filesScanned != 0 {
			t.Errorf("%s: unanalyzed = %+v and %d files scanned, want one file that was not read and 0",
				name, s.unanalyzed, s.stats.filesScanned)
		}
	}
}

// scannerIn returns a scanner for target whose scan root is the directory
// root, as Scan sets it.
func scannerIn(t *testing.T, root, target string) *Scanner {
	t.Helper()
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{Target: target})
	s.root, s.rootInfo = root, info
	return s
}

// What was deleted after the scan found it has nothing left to search. The
// target itself is what the scan was asked for, so it is listed, once.
func TestDeletedEntryIsListedOnlyAsTheTarget(t *testing.T) {
	dir := t.TempDir()
	deleted := filepath.Join(dir, "deleted.py")
	for kind, scan := range map[string]func(*Scanner) error{
		"file":      func(s *Scanner) error { return s.scanFile(deleted) },
		"directory": func(s *Scanner) error { return s.scanDirectory(deleted) },
	} {
		s := scannerIn(t, dir, dir)
		if err := scan(s); err != nil || len(s.unanalyzed) != 0 {
			t.Errorf("a %s in a directory: error %v and unanalyzed = %+v, want neither", kind, err, s.unanalyzed)
		}

		s = scannerIn(t, dir, deleted)
		err := scan(s)
		if err != nil || len(s.unanalyzed) != 1 || s.unanalyzed[0].File != deleted ||
			!s.unanalyzed[0].IsUnread() || s.unanalyzed[0].IsDirectory() != (kind == "directory") {
			t.Errorf("a %s as the target: error %v and unanalyzed = %+v, want %s once, as not read",
				kind, err, s.unanalyzed, deleted)
		}
	}
}

// Any other error is a gap in the report, also one that says nothing about the
// file itself, such as too many open files.
func TestOnlyADeletedFileIsNotListed(t *testing.T) {
	for err, want := range map[error]int{
		fs.ErrNotExist: 0, syscall.ENOENT: 0, syscall.EACCES: 1, syscall.EMFILE: 1, syscall.EIO: 1,
	} {
		dir := t.TempDir()
		s := scannerIn(t, dir, dir)
		s.recordUnread("app.py", unreadReason, &fs.PathError{Op: "open", Path: "app.py", Err: err})
		if len(s.unanalyzed) != want {
			t.Errorf("%v: unanalyzed = %+v, want %d entries", err, s.unanalyzed, want)
		}
	}
}

// A network drive that goes away during a scan takes with it the files that
// were not read yet. Each of them looks deleted, so nothing said that they
// were not scanned. Where the drive was mounted, an empty directory can stay.
func TestFilesOfADirectoryThatIsGoneAreListed(t *testing.T) {
	const files = 300
	for left, leave := range map[string]func(dir string) error{
		"nothing":            func(string) error { return nil },
		"an empty directory": func(dir string) error { return os.Mkdir(dir, 0o755) },
	} {
		dir := filepath.Join(t.TempDir(), "drive")
		for i := 0; i < files; i++ {
			writeFixture(t, filepath.Join(dir, fmt.Sprintf("%03d.py", i)), md5Source)
		}
		var once sync.Once
		var err error
		results := scanWithConfig(t, Config{Target: dir, OnFileScanned: func(string) {
			once.Do(func() {
				if err = os.Rename(dir, dir+"-away"); err == nil {
					err = leave(dir)
				}
			})
		}})
		if err != nil {
			t.Skipf("this system does not move a directory in use: %v", err)
		}
		if n := len(results.UnanalyzedFiles); n == 0 || n+results.FilesScanned != files {
			t.Errorf("%s in its place: %d files scanned and %d listed as not analyzed, want %d together",
				left, results.FilesScanned, n, files)
		}
	}
}

// A build can delete files while a scan runs. The report says nothing about
// them, since they hold nothing left to search.
func TestFilesDeletedDuringTheScanAreNotListed(t *testing.T) {
	const files = 300
	dir := t.TempDir()
	for i := 0; i < files; i++ {
		writeFixture(t, filepath.Join(dir, fmt.Sprintf("%03d.py", i)), md5Source)
	}
	var once sync.Once
	var err error
	results := scanWithConfig(t, Config{Target: dir, OnFileScanned: func(string) {
		once.Do(func() { err = os.Remove(filepath.Join(dir, "299.py")) })
	}})
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesScanned != files-1 || len(results.UnanalyzedFiles) != 0 {
		t.Errorf("%d files scanned and %+v listed as not analyzed, want %d and none",
			results.FilesScanned, results.UnanalyzedFiles, files-1)
	}
}

// Files are scanned at the same time. Each one that was not analyzed is
// listed, in the order of the paths.
func TestEveryFileNotAnalyzedIsListed(t *testing.T) {
	dir := t.TempDir()
	var got, want []string
	for i := 0; i < 300; i++ {
		path := filepath.Join(dir, fmt.Sprintf("%03d", i), "package.json")
		writeFixture(t, path, "{")
		want = append(want, path)
	}
	for _, u := range scanTarget(t, dir).UnanalyzedFiles {
		got = append(got, u.File)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%d files are listed as not analyzed, want %d in the order of their paths", len(got), len(want))
	}
}

// Opening a named pipe waits for a program that writes to it, so a scan of a
// tree with one in it did not end. A socket cannot be opened, and no source is
// lost with it, so it is not a file that could not be read.
func TestNamedPipesAndSocketsInATreeAreNotOpened(t *testing.T) {
	for kind, create := range map[string]func(t *testing.T, path string) error{
		"named pipe": func(t *testing.T, path string) error {
			mkfifo, err := exec.LookPath("mkfifo")
			if err != nil {
				return err
			}
			return exec.Command(mkfifo, path).Run()
		},
		"socket": func(t *testing.T, path string) error {
			listener, err := net.Listen("unix", path)
			if err != nil {
				return err
			}
			t.Cleanup(func() { listener.Close() })
			return nil
		},
	} {
		t.Run(kind, func(t *testing.T) {
			// The path of a socket holds about 100 bytes at most, and the
			// directory t.TempDir makes has a longer name.
			dir, err := os.MkdirTemp("", "cs")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			plain := writeTestFile(t, dir, "plain.py", md5Source)
			events := filepath.Join(dir, "events.py")
			if err := create(t, events); err != nil {
				t.Skipf("this system makes no %s here: %v", kind, err)
			}

			results := scanInTime(t, Config{Target: dir})
			want := []SkippedFile{{File: events, Reason: "named pipe, socket or device"}}
			if !reflect.DeepEqual(results.SkippedFiles, want) || len(results.UnanalyzedFiles) != 0 {
				t.Errorf("skippedFiles = %+v and unanalyzedFiles = %+v, want %+v and none",
					results.SkippedFiles, results.UnanalyzedFiles, want)
			}
			if got := md5Files(results); !reflect.DeepEqual(got, []string{plain}) || results.FilesScanned != 1 {
				t.Errorf("MD5 findings in %v and %d files scanned, want the one in %s", got, results.FilesScanned, plain)
			}

			for name, cfg := range map[string]Config{
				"include patterns": {IncludeGlobs: []string{"plain.*"}},
				"exclude patterns": {ExcludeGlobs: []string{"events.*"}},
				"ignore.files":     {ConfigFile: &ConfigFileRules{IgnoreFiles: []string{"events.*"}}},
			} {
				cfg.Target = dir
				if results := scanInTime(t, cfg); len(results.SkippedFiles) != 0 || results.FilesScanned != 1 {
					t.Errorf("%s: %d files scanned and skippedFiles = %+v, want 1 and none",
						name, results.FilesScanned, results.SkippedFiles)
				}
			}
		})
	}
}

// Of the entries that are neither a regular file nor a directory, only one that
// opens as a file is scanned, whatever its type is called. One that opens as a
// directory, or that has nothing to open, is not listed either. One that cannot
// be looked up goes to scanFile, which lists it with the error.
func TestIsFile(t *testing.T) {
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	inside := filepath.Join(locked, "app.py")
	missing := filepath.Join(dir, "missing.py")
	writeFixture(t, inside, md5Source)

	check := func(path string, typ fs.FileMode, want bool, skipped ...string) {
		t.Helper()
		s := New(Config{Target: dir})
		got := s.isFile(path, typ)
		var reasons []string
		for _, sk := range s.skipped {
			reasons = append(reasons, sk.Reason)
		}
		if got != want || !slices.Equal(reasons, skipped) || len(s.unanalyzed) != 0 {
			t.Errorf("%s of type %v: %v with skipped = %+v and unanalyzed = %+v, want %v, %q and none",
				path, typ, got, s.skipped, s.unanalyzed, want, skipped)
		}
	}
	const skipped = "named pipe, socket or device"
	check(inside, 0, true)
	check(inside, fs.ModeIrregular, true)
	check(locked, fs.ModeIrregular, false)
	check(missing, fs.ModeIrregular, false)
	check(filepath.Join(inside, "below"), fs.ModeIrregular, false)
	check(os.DevNull, fs.ModeIrregular, false, skipped)
	// These types say enough. Windows cannot look up a socket.
	check(missing, fs.ModeNamedPipe, false, skipped)
	check(missing, fs.ModeSocket, false, skipped)
	check(missing, fs.ModeDevice|fs.ModeCharDevice, false, skipped)

	lock(t, locked)
	check(inside, fs.ModeIrregular, true)
}
