//go:build unix

package factory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDiagnoseSetuidHelper_NotRootOwned is unix-only: elsewhere file ownership
// cannot be read and the diagnosis fails closed one criterion earlier.
func TestDiagnoseSetuidHelper_NotRootOwned(t *testing.T) {
	// A file owned by the test user fails the root-ownership criterion (tests
	// never run as root in CI; skip defensively if they do).
	if os.Getuid() == 0 {
		t.Skip("running as root: the ownership criterion would pass")
	}
	path := filepath.Join(t.TempDir(), "abox-helper")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	withHelperCandidates(t, []string{path})

	diag := DiagnoseSetuidHelper()
	if diag.OK {
		t.Fatal("DiagnoseSetuidHelper() reported OK for a non-root-owned helper")
	}
	if diag.Path != path {
		t.Errorf("Path = %q, want %q (the candidate that got furthest)", diag.Path, path)
	}
	if !strings.Contains(diag.Reason, "not owned by root") {
		t.Errorf("Reason = %q, want the root-ownership criterion", diag.Reason)
	}
}
