package factory

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/version"
)

// setCLIVersion overrides this binary's build version for one test.
func setCLIVersion(t *testing.T, v, commit string) {
	t.Helper()
	oldV, oldC := version.Version, version.Commit
	version.Version, version.Commit = v, commit
	t.Cleanup(func() { version.Version, version.Commit = oldV, oldC })
}

func TestCheckHelperVersion_DevSkewWarnsAndContinues(t *testing.T) {
	setCLIVersion(t, "v1.2.3-4-gabc1234", "abc1234")

	var errOut bytes.Buffer
	if err := checkHelperVersion(&errOut, "pong v1.2.3 def5678"); err != nil {
		t.Fatalf("dev skew should not fail, got %v", err)
	}
	if !strings.HasPrefix(errOut.String(), "Warning: privilege helper version mismatch") {
		t.Errorf("expected a mismatch warning, got %q", errOut.String())
	}
}

func TestCheckHelperVersion_ReleaseSkewFails(t *testing.T) {
	setCLIVersion(t, "v1.2.3", "abc1234")

	var errOut bytes.Buffer
	if err := checkHelperVersion(&errOut, "pong v1.2.2 def5678"); err == nil {
		t.Fatal("release skew should fail")
	}
	if errOut.Len() != 0 {
		t.Errorf("hard error should not also print a warning, got %q", errOut.String())
	}
}

// withHelperCandidates swaps the setuid helper search paths for the test.
func withHelperCandidates(t *testing.T, candidates []string) {
	t.Helper()
	orig := setuidHelperCandidates
	setuidHelperCandidates = candidates
	t.Cleanup(func() { setuidHelperCandidates = orig })
}

func TestDiagnoseSetuidHelper_NotFound(t *testing.T) {
	withHelperCandidates(t, []string{filepath.Join(t.TempDir(), "abox-helper")})

	diag := DiagnoseSetuidHelper()
	if diag.OK {
		t.Fatal("DiagnoseSetuidHelper() reported OK for a missing helper")
	}
	if diag.Path != "" {
		t.Errorf("Path = %q, want empty for a missing helper", diag.Path)
	}
	if !strings.Contains(diag.Reason, "not found") {
		t.Errorf("Reason = %q, want a not-found explanation", diag.Reason)
	}
}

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

func TestDiagnoseSetuidHelper_BestCandidateWins(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root: the ownership criterion would pass")
	}
	// First candidate missing entirely, second exists but fails a later
	// criterion: the diagnosis must report the second (it got further).
	missing := filepath.Join(t.TempDir(), "missing")
	present := filepath.Join(t.TempDir(), "abox-helper")
	if err := os.WriteFile(present, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	withHelperCandidates(t, []string{missing, present})

	diag := DiagnoseSetuidHelper()
	if diag.OK {
		t.Fatal("unexpected OK")
	}
	if diag.Path != present {
		t.Errorf("Path = %q, want %q", diag.Path, present)
	}
}

func TestFindSetuidHelper_DelegatesToDiagnosis(t *testing.T) {
	withHelperCandidates(t, []string{filepath.Join(t.TempDir(), "abox-helper")})
	if path := findSetuidHelper(); path != "" {
		t.Fatalf("findSetuidHelper() = %q, want empty for a missing helper", path)
	}
}
