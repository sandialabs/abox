// Package fsutil holds small filesystem helpers shared across abox.
package fsutil

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// copyContents streams src into dst with a 1 MiB buffer (fewer syscalls than the
// 32 KiB io.Copy default). A package var so a fault-injection test can force a
// mid-copy error on the fallback path.
var copyContents = func(dst io.Writer, src io.Reader) error {
	buf := make([]byte, 1<<20)
	_, err := io.CopyBuffer(dst, src, buf)
	return err
}

// reflink is the copy-on-write fast path (indirected via a var so a test can
// force the buffered fallback regardless of the underlying filesystem).
var reflink = reflinkClone

// CopyFile copies a regular file from src to dst. The source must be a regular
// file (symlinks, devices and FIFOs are rejected, e.g. from a crafted import
// archive). It uses a copy-on-write reflink fast path where the filesystem
// supports it (btrfs/xfs — near-instant, no extra space for a multi-GB image),
// falling back to a buffered byte copy otherwise.
//
// The write is atomic and durable: contents are written to a temp file in dst's
// directory, fsync'd, then renamed over dst (and the parent directory is fsync'd
// so the rename itself survives a crash), so a crash or a mid-copy failure never
// leaves a partial or truncated dst — either the old dst survives or the new one
// appears whole. On any error the temp file is removed. The destination inherits
// the source file's permission bits (so a 0600 disk image is not silently widened
// on copy); callers that need a different mode chmod afterwards. Note that when
// dst already exists this replaces it (and its mode) rather than truncating it in
// place.
func CopyFile(src, dst string) error {
	_, _, err := copyFile(src, dst, false, nil)
	return err
}

// CopyFileChecked copies like CopyFile and returns the hex SHA-256 of the bytes
// it wrote, with the size and times of the file it wrote them to. Before dst is
// replaced, accept (if not nil) is called with that digest; an error from it is
// returned and dst is left as it was.
//
// Both are taken from the temp file that is then renamed into place, not from
// src and not from dst afterwards, so they describe exactly the file this call
// installed, even if src is rewritten while the copy runs or dst is replaced
// again straight after it.
func CopyFileChecked(src, dst string, accept func(sha256hex string) error) (sha256hex string, written os.FileInfo, err error) {
	return copyFile(src, dst, true, accept)
}

// checkedDigest returns the hex SHA-256 of everything in f, after offering it
// to accept (if not nil), whose error it passes on.
func checkedDigest(f *os.File, accept func(sha256hex string) error) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if err := copyContents(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if accept != nil {
		if err := accept(sum); err != nil {
			return "", err
		}
	}
	return sum, nil
}

func copyFile(src, dst string, digest bool, accept func(sha256hex string) error) (string, os.FileInfo, error) {
	// Lstat (not Stat) so a symlinked src is rejected rather than followed.
	info, err := os.Lstat(src)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("source is not a regular file: %s", src)
	}

	in, err := os.Open(src)
	if err != nil {
		return "", nil, err
	}
	defer in.Close()

	// Temp file in the SAME directory as dst so the final rename is atomic (a
	// cross-directory rename would not be, and could fail with EXDEV).
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".copy-*")
	if err != nil {
		return "", nil, err
	}
	tmpPath := tmp.Name()

	// Remove the temp on any error path; a no-op once the rename has consumed it.
	success := false
	defer func() {
		if !success {
			tmp.Close()
			os.Remove(tmpPath)
		}
	}()

	// Fast path: reflink (FICLONE). Fails cleanly (EXDEV/EOPNOTSUPP) when
	// unsupported, in which case we fall back to a buffered copy.
	if err := reflink(tmp, in); err != nil {
		if err := copyContents(tmp, in); err != nil {
			return "", nil, err
		}
	}

	// Match the destination's mode to the source file's permission bits. CreateTemp
	// makes the temp 0600; neither reflink (FICLONE clones data, not mode) nor the
	// buffered fallback copies the mode, so set it explicitly. This avoids silently
	// widening a 0600 image to world-rw on copy (e.g. an exported snapshot written
	// to a user-chosen path outside the 0700 storage tree).
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return "", nil, err
	}
	if err := tmp.Sync(); err != nil {
		return "", nil, err
	}

	var sum string
	if digest {
		if sum, err = checkedDigest(tmp, accept); err != nil {
			return "", nil, err
		}
	}
	written, err := tmp.Stat()
	if err != nil {
		return "", nil, err
	}
	if err := tmp.Close(); err != nil {
		return "", nil, err
	}

	if err := os.Rename(tmpPath, dst); err != nil {
		return "", nil, err
	}
	success = true

	// fsync the parent directory so the rename (the directory entry update) is
	// durable across a crash, not just the file contents. Best-effort: a failure
	// here does not undo the completed copy, and some filesystems reject dir sync.
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return sum, written, nil
}
