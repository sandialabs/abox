package logutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotateWriter_Write(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 1024, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	data := []byte("hello world\n")
	n, err := w.Write(data)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if n != len(data) {
		t.Errorf("Write returned %d, want %d", n, len(data))
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(content) != "hello world\n" {
		t.Errorf("got %q, want %q", string(content), "hello world\n")
	}
}

func TestRotateWriter_Rotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	// Small MaxSize to trigger rotation
	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 50, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	// Write enough data to trigger rotation
	chunk := strings.Repeat("x", 30) + "\n"
	for i := range 5 {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatalf("Write %d failed: %v", i, err)
		}
	}

	// Check that backup files exist
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Error("expected backup .1 to exist")
	}
}

func TestRotateWriter_MaxBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 20, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	// Write enough data to trigger multiple rotations
	for i := range 10 {
		if _, err := w.Write([]byte(strings.Repeat("a", 25) + "\n")); err != nil {
			t.Fatalf("Write %d failed: %v", i, err)
		}
	}

	// Backup .3 should NOT exist (maxBackups=2)
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("backup .3 should not exist with maxBackups=2")
	}
}

func TestRotateWriter_Close(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 1024, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Double close should be fine
	if err := w.Close(); err != nil {
		t.Fatalf("double Close failed: %v", err)
	}
}

func TestRotateWriter_DefaultConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	// Zero-value config should get defaults
	w, err := NewRotateWriter(path, RotateConfig{})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	if w.config.MaxSize != DefaultMaxSize {
		t.Errorf("MaxSize = %d, want %d", w.config.MaxSize, DefaultMaxSize)
	}
	if w.config.MaxBackups != DefaultMaxBackups {
		t.Errorf("MaxBackups = %d, want %d", w.config.MaxBackups, DefaultMaxBackups)
	}
}

func TestRotateWriter_Size(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 1024, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	if _, err := w.Write([]byte("12345")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	if size := w.Size(); size != 5 {
		t.Errorf("Size() = %d, want 5", size)
	}
}

func TestRotateWriter_RecoversAfterFailedReopen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not stop root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 10, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()

	if _, err := w.Write([]byte("0123456789abc\n")); err != nil {
		t.Fatalf("first write: %v", err)
	}

	restorePerms := func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.Chmod(path, 0o600)
	}
	t.Cleanup(restorePerms)
	// Make the rotation's rename and reopen fail once.
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("lost\n")); err == nil {
		t.Skip("permission bits did not block the reopen (e.g. CAP_DAC_OVERRIDE)")
	}
	restorePerms()

	if _, err := w.Write([]byte("kept\n")); err != nil {
		t.Fatalf("write after the failure cleared: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "kept") {
		t.Fatalf("log does not contain the later write: %q", data)
	}
}

func TestRotateWriter_WriteAfterCloseFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 1024, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("after close\n")); err == nil {
		t.Fatal("write after Close succeeded")
	}
}

func TestRotateWriter_DoesNotReopenThroughSymlink(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not stop root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := NewRotateWriter(path, RotateConfig{MaxSize: 10, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewRotateWriter failed: %v", err)
	}
	defer func() { _ = w.Close() }()
	if _, err := w.Write([]byte("0123456789abc\n")); err != nil {
		t.Fatalf("first write: %v", err)
	}

	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("lost\n")); err == nil {
		t.Skip("permission bits did not block the reopen (e.g. CAP_DAC_OVERRIDE)")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}

	if _, err := w.Write([]byte("redirected\n")); err == nil {
		t.Fatal("write through a symlinked log path succeeded")
	}
	if data, _ := os.ReadFile(target); len(data) != 0 {
		t.Fatalf("symlink target was written: %q", data)
	}
}
