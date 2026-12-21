package images

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDigestRecord(t *testing.T) {
	image := filepath.Join(t.TempDir(), "ubuntu.qcow2")
	digest := strings.Repeat("ab", 32)
	if _, ok := ReadDigestRecord(image); ok {
		t.Fatal("a record was read for a missing image")
	}
	if err := os.WriteFile(image, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadDigestRecord(image); ok {
		t.Fatal("a record was read before one was written")
	}
	info, err := os.Stat(image)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteDigestRecord(image, digest, info); err != nil {
		t.Fatal(err)
	}
	if got, ok := ReadDigestRecord(image); !ok || got != digest {
		t.Fatalf("ReadDigestRecord = %q, %v; want %q", got, ok, digest)
	}

	// Losing access to the image (what a VM run does) does not invalidate it.
	if err := os.Chmod(image, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadDigestRecord(image); !ok {
		t.Error("the record stopped applying when the image became unreadable")
	}

	// A different file at the path, even one of the same size, is not vouched for.
	if err := os.Remove(image); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(image, later, later); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadDigestRecord(image); ok {
		t.Error("a stale record was accepted for a replaced image")
	}

	RemoveDigestRecord(image)
	if _, err := os.Stat(DigestRecordPath(image)); !os.IsNotExist(err) {
		t.Errorf("record still present after removal: %v", err)
	}
	RemoveDigestRecord(image) // absent: no-op
}

func TestReadDigestRecordRejectsMalformed(t *testing.T) {
	image := filepath.Join(t.TempDir(), "ubuntu.qcow2")
	if err := os.WriteFile(image, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", "deadbeef 5 1", strings.Repeat("ab", 32) + " five 1", strings.Repeat("ab", 32)} {
		if err := os.WriteFile(DigestRecordPath(image), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadDigestRecord(image); ok {
			t.Errorf("malformed record %q was accepted", content)
		}
	}
}
