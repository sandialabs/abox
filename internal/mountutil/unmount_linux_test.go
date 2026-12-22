//go:build linux

package mountutil

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeBin puts an executable named name in dir.
func fakeBin(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFusermountPath(t *testing.T) {
	t.Run("prefers fusermount", func(t *testing.T) {
		dir := t.TempDir()
		want := fakeBin(t, dir, "fusermount")
		fakeBin(t, dir, "fusermount3")
		t.Setenv("PATH", dir)
		if got, err := FusermountPath(); err != nil || got != want {
			t.Errorf("FusermountPath() = %q, %v; want %q", got, err, want)
		}
	})
	// A RHEL 9+ host with fuse-sshfs has fuse3 only.
	t.Run("falls back to fusermount3", func(t *testing.T) {
		dir := t.TempDir()
		want := fakeBin(t, dir, "fusermount3")
		t.Setenv("PATH", dir)
		if got, err := FusermountPath(); err != nil || got != want {
			t.Errorf("FusermountPath() = %q, %v; want %q", got, err, want)
		}
	})
	t.Run("neither", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if got, err := FusermountPath(); err == nil {
			t.Errorf("FusermountPath() = %q; want an error", got)
		}
		if err := Unmount("/nonexistent", false); err == nil {
			t.Error("Unmount succeeded with no unmount helper installed")
		}
	})
}
