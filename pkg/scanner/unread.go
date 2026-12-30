// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// unreadReason starts the Reason of a file that could not be read, and
// unreadDirReason that of a directory that could not be listed. The system's
// own words follow, as in "could not be read: permission denied".
const (
	unreadReason    = "could not be read: "
	unreadDirReason = "directory " + unreadReason
)

// programReason is the Reason of a target that starts with the bytes that mark
// a compiled program.
const programReason = "starts like a compiled program: the scanner reads source text"

// notAFileReason is the Reason of an entry in the scanned directory that is no
// file. The scanner does not open it.
const notAFileReason = "named pipe, socket or device"

// minifiedReason starts every Reason that marks a file as minified or
// generated code, by its name or by its lines.
const minifiedReason = "minified"

// kindReason starts the Reason of a target that the scanner leaves out for its
// name, as in "files of this kind are not scanned: lock file".
const kindReason = "files of this kind are not scanned: "

// binaryKind and sourceMapKind are the kinds that were built from other files.
const (
	binaryKind    = "binary file"
	sourceMapKind = "source map"
)

// IsUnscannedKind reports whether the file is a target that the scanner leaves
// out for its name, and that holds text of its own.
func (u UnanalyzedFile) IsUnscannedKind() bool {
	return strings.HasPrefix(u.Reason, kindReason) && !u.IsBuilt()
}

// IsUnreadManifest reports whether the file is a dependency manifest that the
// scanner has no reader for.
func (u UnanalyzedFile) IsUnreadManifest() bool {
	return u.Reason == unreadManifestReason
}

// IsUnread reports whether the file or directory could not be read.
func (u UnanalyzedFile) IsUnread() bool {
	return strings.HasPrefix(u.Reason, unreadReason) || u.IsDirectory()
}

// IsDirectory reports whether the entry is a directory that could not be
// listed, so that the scan did not see what it holds.
func (u UnanalyzedFile) IsDirectory() bool {
	return strings.HasPrefix(u.Reason, unreadDirReason)
}

// IsBuilt reports whether the file was not searched because it looks minified,
// generated or compiled, so that the source it was built from is what to scan.
func (u UnanalyzedFile) IsBuilt() bool {
	switch u.Reason {
	case programReason, kindReason + binaryKind, kindReason + sourceMapKind:
		return true
	}
	return strings.HasPrefix(u.Reason, minifiedReason)
}

// IsIgnorable reports whether the file is a target that a rule of the scanner's
// own left out, and that has a name, so that a pattern of the user's, in
// --exclude or ignore.files, can accept that it is not scanned.
func (u UnanalyzedFile) IsIgnorable() bool {
	return (u.IsBuilt() || u.IsUnscannedKind() || u.IsUnreadManifest()) && !isDescriptor(u.File)
}

// IsMinified reports whether the file was skipped because it looks minified or
// generated.
func (sk SkippedFile) IsMinified() bool {
	return strings.HasPrefix(sk.Reason, minifiedReason)
}

// isDescriptor reports whether path stands for a file or pipe that is already
// open, as /dev/stdin does, and so is no name of that file. zsh on Linux gives
// a process substitution the last of the three forms.
func isDescriptor(path string) bool {
	return path == "/dev/stdin" || strings.HasPrefix(path, "/dev/fd/") || strings.HasPrefix(path, "/proc/self/fd/")
}

// isTarget reports whether path is the scan target itself. For a file the scan
// reads, that means the target is one file or a pipe.
func (s *Scanner) isTarget(path string) bool {
	return path == s.config.Target
}

// notAnalyzed lists a file or directory as one the scanner could not analyze.
func (s *Scanner) notAnalyzed(u UnanalyzedFile) {
	s.mu.Lock()
	s.unanalyzed = append(s.unanalyzed, u)
	s.mu.Unlock()
}

// recordUnread lists the file or directory at path as not analyzed because of
// err, the error that opening, reading or listing it gave. reason is
// unreadReason or unreadDirReason. What was deleted after the walk found it has
// nothing left to search, and is not listed, unless the scanned directory is
// gone as well, as when a network drive is disconnected during the scan. The
// empty directory that the drive was mounted on is not the scanned one. The
// loss of a drive mounted below the scanned directory looks like a deletion.
func (s *Scanner) recordUnread(path, reason string, err error) {
	if errors.Is(err, fs.ErrNotExist) && !s.isTarget(path) {
		if root, rootErr := os.Stat(s.root); rootErr == nil && os.SameFile(root, s.rootInfo) {
			return
		}
	}
	// The report names the path beside the reason, so the reason does not.
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	s.notAnalyzed(UnanalyzedFile{File: path, Reason: reason + err.Error()})
}

// notAFile holds the types of an entry that is no file. fs.ModeIrregular, a
// type Go has no name for, is not one of them: Windows gives it to some files
// that open and read as any other does.
const notAFile = fs.ModeNamedPipe | fs.ModeSocket | fs.ModeDevice

// isFile reports whether the entry at path, which the walk gave the type typ,
// opens as a file. An entry that opens as a directory, or that has nothing to
// open, holds no source of its own. A named pipe, socket or device is listed
// as skipped and is not opened: opening a named pipe waits until a program
// writes to it.
func (s *Scanner) isFile(path string, typ fs.FileMode) bool {
	if typ.IsRegular() {
		return true
	}
	if typ&notAFile == 0 {
		info, err := os.Stat(path)
		if err != nil {
			// scanFile meets any other error too, and lists the file with it.
			return !nothingToOpen(err)
		}
		typ = info.Mode()
	}
	if typ&notAFile != 0 {
		s.skip(path, notAFileReason)
		return false
	}
	return !typ.IsDir()
}

// nothingToOpen reports whether err says that there is no file at a path.
func nothingToOpen(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR)
}

// leaveOut lists a file that is not searched, because of what it holds or
// because the scanner has no reader for it. In a directory it is one of the
// skipped files. When it is the target, nothing else was scanned, so it is
// listed as not analyzed, which fails gate.
func (s *Scanner) leaveOut(path, reason string) {
	if s.isTarget(path) {
		s.notAnalyzed(UnanalyzedFile{File: path, Reason: reason})
		return
	}
	s.skip(path, reason)
}
