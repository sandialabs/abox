package images

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A digest record sits beside a stored base image and says what the image's
// content was when it was put there.
//
// Under libvirt the stored image becomes unreadable to the user who owns the
// store: a VM run leaves it owned by the QEMU user. Reading it again means
// replacing it from the user's download cache, and the cache may by then hold a
// different image under the same name (`abox base pull` again). Replacing a
// backing file with different content corrupts every disk layered on it, so
// the replacement has to be compared with what was stored, which can no longer
// be read. The record is what remains readable: an ordinary file of the
// caller's, which libvirt does not touch.
//
// The record also carries the image's size and modification time, both of
// which stat reports for a file that cannot be opened. A record that does not
// match them describes some earlier image at that path and is ignored, so
// whatever else writes or replaces a stored image cannot leave a record that
// vouches for the wrong content.

// digestRecordSuffix is appended to the image's file name. It keeps the record
// out of every listing that selects images by their extension.
const digestRecordSuffix = ".sha256"

// DigestRecordPath returns where the record for a stored image lives.
func DigestRecordPath(image string) string {
	return image + digestRecordSuffix
}

// ReadDigestRecord returns the recorded hex SHA-256 of a stored image. ok is
// false when there is no record or the record is not for the file now at that
// path.
func ReadDigestRecord(image string) (sha256hex string, ok bool) {
	info, err := os.Lstat(image)
	if err != nil {
		return "", false
	}
	data, err := os.ReadFile(DigestRecordPath(image))
	if err != nil {
		return "", false
	}
	fields := strings.Fields(string(data))
	if len(fields) != 3 || len(fields[0]) != 64 {
		return "", false
	}
	size, serr := strconv.ParseInt(fields[1], 10, 64)
	mtime, merr := strconv.ParseInt(fields[2], 10, 64)
	if serr != nil || merr != nil || size != info.Size() || mtime != info.ModTime().UnixNano() {
		return "", false
	}
	return fields[0], true
}

// WriteDigestRecord records the hex SHA-256 of a stored image. hashed describes
// the file the digest was computed from (os.File.Stat on the descriptor that
// was read); the record is bound to its size and modification time, so if a
// different file is at the path by now, the record simply does not apply to it.
func WriteDigestRecord(image, sha256hex string, hashed os.FileInfo) error {
	tmp, err := os.CreateTemp(filepath.Dir(image), ".record-*")
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(tmp, "%s %d %d\n", sha256hex, hashed.Size(), hashed.ModTime().UnixNano())
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), DigestRecordPath(image))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// RemoveDigestRecord deletes a stored image's record, if it has one.
func RemoveDigestRecord(image string) {
	_ = os.Remove(DigestRecordPath(image))
}
