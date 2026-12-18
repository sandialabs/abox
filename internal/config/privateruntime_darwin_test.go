//go:build darwin

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPrivateRuntimeDir_DarwinUsesPrivateTMPDIR: macOS has no per-user runtime
// dir, but $TMPDIR is per-user 0700, so sockets live directly in it (as in
// v0.10) instead of a per-uid subdirectory that would cost sun_path budget.
func TestPrivateRuntimeDir_DarwinUsesPrivateTMPDIR(t *testing.T) {
	tmp := t.TempDir() // created 0700 by the test framework
	t.Setenv("TMPDIR", tmp)
	t.Setenv("XDG_RUNTIME_DIR", "")

	dir, err := PrivateRuntimeDir()
	if err != nil {
		t.Fatalf("PrivateRuntimeDir: %v", err)
	}
	if dir != filepath.Clean(tmp) {
		t.Fatalf("PrivateRuntimeDir = %q, want $TMPDIR %q", dir, tmp)
	}
}

// TestPrivateRuntimeDir_DarwinSharedTMPDIRFallsBack: a group/other-writable
// $TMPDIR (e.g. TMPDIR=/tmp) is not trusted; the per-uid fallback is used.
func TestPrivateRuntimeDir_DarwinSharedTMPDIRFallsBack(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o1777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	t.Setenv("XDG_RUNTIME_DIR", "")

	dir, err := PrivateRuntimeDir()
	if err != nil {
		t.Fatalf("PrivateRuntimeDir: %v", err)
	}
	if dir == filepath.Clean(tmp) {
		t.Fatalf("PrivateRuntimeDir used a shared $TMPDIR %q", dir)
	}
}
