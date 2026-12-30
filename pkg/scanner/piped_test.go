// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// descriptorTarget returns a path that stands for an open descriptor holding
// content, as /dev/stdin does: a pipe, or a regular file when fromFile is set.
func descriptorTarget(t *testing.T, content string, fromFile bool) string {
	t.Helper()
	if fromFile {
		return openFileTarget(t, content, 0)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	go func() {
		defer w.Close()
		_, _ = w.WriteString(content)
	}()
	return descriptorPath(t, r)
}

// openFileTarget is descriptorTarget for a regular file that was read up to
// the given byte before.
func openFileTarget(t *testing.T, content string, read int64) string {
	t.Helper()
	f, err := os.Open(writeTestFile(t, t.TempDir(), "input", content))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if _, err := f.Seek(read, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	return descriptorPath(t, f)
}

// descriptorPath returns the path under which f can be opened as a descriptor.
func descriptorPath(t *testing.T, f *os.File) string {
	t.Helper()
	if _, err := os.Stat("/dev/fd"); err != nil {
		t.Skip("this system has no /dev/fd")
	}
	return fmt.Sprintf("/dev/fd/%d", f.Fd())
}

// On macOS a path such as /dev/stdin gives the file that is open already, with
// its reading position. The scan read only what an earlier command had left of
// it, and `gate` passed when that was nothing.
func TestOpenFileIsReadFromItsStart(t *testing.T) {
	const content = "md5.New()\nx = 1\nmd5.New()\n"
	for _, tt := range []struct {
		name string
		read int64
	}{
		{"nothing was read before", 0},
		{"part of the first line was read before", 4},
		{"the first line was read before", int64(len("md5.New()\n"))},
		{"the whole file was read before", int64(len(content))},
	} {
		results := scanTarget(t, openFileTarget(t, content, tt.read))
		var lines []int
		for _, f := range md5Findings(results) {
			lines = append(lines, f.Line)
		}
		slices.Sort(lines)
		if !slices.Equal(lines, []int{1, 3}) || results.LinesScanned != 3 || results.BytesScanned != int64(len(content)) {
			t.Errorf("%s: MD5 findings on lines %v, %d lines and %d bytes scanned; want [1 3], 3 and %d",
				tt.name, lines, results.LinesScanned, results.BytesScanned, len(content))
		}
	}
}

// A pipe gives what it holds only once, and on macOS a path under /dev/fd
// shares its reading position with the descriptor. The checks that look at the
// start of a file therefore took it away from the scan: eight bytes went to the
// check for a compiled program and the next 8 KB to the check for a saved
// report, and `gate` passed on source that holds MD5.
func TestSourceOnADescriptorIsReadFromItsFirstByte(t *testing.T) {
	const fillerLines = 11000 // 66 KB, and a pipe holds 64 KB at a time
	for _, tt := range []struct {
		name     string
		content  string
		lines    []int
		pipeOnly bool
	}{
		{"nothing", "", nil, false},
		{"a call in the first bytes", "md5.New()\n", []int{1}, false},
		{"a short file", md5Source, []int{2}, false},
		{
			"more than a pipe holds at a time",
			"md5.New()\n" + strings.Repeat("x = 1\n", fillerLines) + "md5.New()\n",
			[]int{1, fillerLines + 2},
			true,
		},
	} {
		for _, from := range []string{"pipe", "file"} {
			if tt.pipeOnly && from == "file" {
				continue
			}
			t.Run(tt.name+", "+from, func(t *testing.T) {
				results := scanTarget(t, descriptorTarget(t, tt.content, from == "file"))
				var lines []int
				for _, f := range md5Findings(results) {
					lines = append(lines, f.Line)
				}
				slices.Sort(lines)
				if !slices.Equal(lines, tt.lines) {
					t.Errorf("MD5 findings on lines %v, want %v", lines, tt.lines)
				}
				if want := strings.Count(tt.content, "\n"); results.FilesScanned != 1 || results.LinesScanned != want {
					t.Errorf("scanned %d files and %d lines, want 1 and %d", results.FilesScanned, results.LinesScanned, want)
				}
				if want := int64(len(tt.content)); results.BytesScanned != want {
					t.Errorf("scanned %d bytes, want %d", results.BytesScanned, want)
				}
			})
		}
	}
}

// targetsHolding returns content as a pipe, as an open file and as a path.
func targetsHolding(t *testing.T, content string) map[string]string {
	t.Helper()
	return map[string]string{
		"pipe":      descriptorTarget(t, content, false),
		"open file": descriptorTarget(t, content, true),
		"path":      writeTestFile(t, t.TempDir(), "input", content),
	}
}

// A target that is one file or a pipe is all there is to scan. When it was not
// searched because of what it holds, `gate` passed all the same: a compiled
// program was not named, and minified code was listed as skipped.
func TestTargetNotSearchedForWhatItHoldsIsNotAnalyzed(t *testing.T) {
	long := `x = "` + strings.Repeat("a", 600) + `"; md5.New()`
	for _, tt := range []struct{ name, content, reason string }{
		{"a compiled program", "\x7fELF\nmd5.New()\n", "starts like a compiled program: the scanner reads source text"},
		{"long lines", long + "\n", fmt.Sprintf("minified or generated: its lines average %d bytes", len(long))},
		{"a line of 1 MB", strings.Repeat("a", 1<<20) + "\n", "minified or generated: a line is 1 MB or longer"},
	} {
		for from, target := range targetsHolding(t, tt.content) {
			results := scanTarget(t, target)
			want := []UnanalyzedFile{{File: target, Reason: tt.reason}}
			if !reflect.DeepEqual(results.UnanalyzedFiles, want) || len(results.SkippedFiles) != 0 || results.FilesScanned != 0 {
				t.Errorf("%s, %s: unanalyzedFiles %+v, skippedFiles %+v and %d files scanned, want %+v, none and 0",
					tt.name, from, results.UnanalyzedFiles, results.SkippedFiles, results.FilesScanned, want)
			}
		}
	}
}

// In a directory a compiled program is left out, whatever its name.
func TestCompiledProgramInADirectoryIsNotScanned(t *testing.T) {
	dir := t.TempDir()
	plain := writeTestFile(t, dir, "plain.py", md5Source)
	for name, start := range map[string]string{
		"elf": "\x7fELF", "elf.py": "\x7fELF", "windows": "MZ\x90\x00",
		"macho": "\xcf\xfa\xed\xfe", "universal": "\xca\xfe\xba\xbe",
	} {
		writeTestFile(t, dir, name, start+"\nmd5.New()\n")
	}
	results := scanTarget(t, dir)
	if got := md5Files(results); !slices.Equal(got, []string{plain}) || results.FilesScanned != 1 {
		t.Errorf("MD5 findings in %v and %d files scanned, want the one in %s", got, results.FilesScanned, plain)
	}
	if len(results.UnanalyzedFiles) != 0 || len(results.SkippedFiles) != 0 {
		t.Errorf("unanalyzedFiles = %+v and skippedFiles = %+v, want none", results.UnanalyzedFiles, results.SkippedFiles)
	}
}

// A long file is read to its end, as source and as a dependency manifest.
func TestLongFilesAreReadToTheEnd(t *testing.T) {
	dir := t.TempDir()
	rule := "# " + strings.Repeat("-", 125) + "\n"
	source := writeTestFile(t, dir, "app.py", strings.Repeat(rule, 24<<10)+md5Source) // 3 MB
	manifest := writeTestFile(t, dir, "requirements.txt", strings.Repeat(rule, 1<<10)+"pycryptodome==3.20.0\n")

	results := scanTarget(t, dir)
	if got := md5Files(results); !slices.Equal(got, []string{source}) {
		t.Errorf("MD5 findings in %v, want the one at the end of %s", got, source)
	}
	if !slices.ContainsFunc(results.Findings, func(f Finding) bool { return f.File == manifest }) {
		t.Errorf("no finding for the library at the end of %s", manifest)
	}
}

// A tree can hold more files than a process may have open, so each one is
// closed when it has been read. The garbage collector would close them some
// time later, so it is off here.
func TestScannedFilesAreClosed(t *testing.T) {
	if _, err := os.Stat("/dev/fd"); err != nil {
		t.Skip("this system does not number the open files of a process")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	const files = 200
	// A file that is opened gets the lowest number that is free.
	nextNumber := func() uintptr {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return f.Fd()
	}
	dir := t.TempDir()
	for i := 0; i < files; i++ {
		writeTestFile(t, dir, fmt.Sprintf("%03d.py", i), md5Source)
	}
	before := nextNumber()
	if results := scanTarget(t, dir); results.FilesScanned != files {
		t.Fatalf("%d files scanned, want %d", results.FilesScanned, files)
	}
	if after := nextNumber(); after > before+files/10 {
		t.Errorf("the next open file is number %d, and was number %d before the scan: scanned files are still open", after, before)
	}
}

// A saved report is read like any other file, also when it is the target or
// comes through a pipe.
func TestSavedReportThatIsTheTargetIsRead(t *testing.T) {
	const report = `{"tool": {"name": "CryptoScan"}, "match": "md5.New()"}` + "\n"
	for from, target := range targetsHolding(t, report) {
		results := scanTarget(t, target)
		if results.FilesScanned != 1 || results.BytesScanned != int64(len(report)) || len(md5Findings(results)) != 1 {
			t.Errorf("%s: scanned %d files, %d bytes, %d MD5 findings, want 1, %d and 1",
				from, results.FilesScanned, results.BytesScanned, len(md5Findings(results)), len(report))
		}
	}
}

// Opening a named pipe waits for a writer. A scan that opened one twice waited
// for a second writer, or read what the first opening had left. The name of the
// pipe says nothing about what is written to it, so no rule on names applies to
// it. One would keep source.py.bak out of the scan, count a call in README.md
// as documentation, withhold it in api-docs.py and not read build.gradle.
func TestNamedPipeIsOpenedOnce(t *testing.T) {
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("this system has no mkfifo")
	}
	const content = md5Source
	for _, name := range []string{"source.py", "source.py.bak", "README.md", "api-docs.py", "build.gradle"} {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), name)
			if out, err := exec.Command(mkfifo, target).CombinedOutput(); err != nil {
				t.Skipf("mkfifo: %v: %s", err, out)
			}
			go func() {
				w, err := os.OpenFile(target, os.O_WRONLY, 0)
				if err != nil {
					return
				}
				defer w.Close()
				_, _ = w.WriteString(content)
			}()

			done := make(chan *Results, 1)
			go func() {
				results, _ := New(Config{Target: target, MinSeverity: SeverityInfo}).Scan()
				done <- results
			}()
			select {
			case results := <-done:
				if results == nil || results.FilesScanned != 1 || results.BytesScanned != int64(len(content)) {
					t.Fatalf("got %+v, want one file of %d bytes", results, len(content))
				}
				if got := md5Findings(results); len(got) != 1 || got[0].Severity != SeverityCritical {
					t.Errorf("MD5 findings = %+v, want one, and CRITICAL", got)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the scan still waits for a second writer after 10 seconds")
			}
		})
	}
}

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// The check on the start of a file comes to the end of one that is shorter. A
// terminal that is read again after that waits for the user to end the input a
// second time, and a read error that is not kept is lost.
func TestInputIsNotReadPastItsFirstError(t *testing.T) {
	broken := errors.New("input/output error")
	for _, tt := range []struct{ first, want error }{{io.EOF, nil}, {broken, broken}} {
		reads := 0
		counter := &byteCounter{r: readerFunc(func(p []byte) (int, error) {
			reads++
			switch reads {
			case 1:
				return copy(p, "md5"), nil
			case 2:
				return 0, tt.first
			}
			return 0, io.EOF
		})}
		source := bufio.NewReader(counter)
		_, _ = source.Peek(magicSize)
		lines, err := readLines(source)
		if len(lines) != 1 || err != tt.want || counter.n != 3 || reads != 2 {
			t.Errorf("first error %v: %d lines, error %v, %d bytes and %d reads, want 1, %v, 3 and 2",
				tt.first, len(lines), err, counter.n, reads, tt.want)
		}
	}
}
