//go:build unix

package doctor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sandialabs/abox/internal/privilege"
	"github.com/sandialabs/abox/internal/version"
)

// setCLIVersion overrides this binary's build version for one test.
func setCLIVersion(t *testing.T, v, commit string) {
	t.Helper()
	oldV, oldC := version.Version, version.Commit
	version.Version, version.Commit = v, commit
	t.Cleanup(func() { version.Version, version.Commit = oldV, oldC })
}

// fakeHelper writes an executable that answers `--version` like abox-helper,
// so checkHelperVersion runs its real exec-and-compare path.
func fakeHelper(t *testing.T, ver, commit string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "abox-helper")
	script := "#!/bin/sh\necho 'abox-helper " + ver + " (commit: " + commit + ", built: 2026-12-01T00:00:00Z)'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCheckHelperVersion grades a real installed-helper probe with the same
// rules the privilege-helper handshake applies (privilege.CheckHelperVersion):
// a leading "v" and commit abbreviation are not mismatches, a release CLI
// fails on real skew (privileged operations refuse that helper), and a dev
// CLI only warns.
func TestCheckHelperVersion(t *testing.T) {
	cases := []struct {
		name                 string
		cliVer, cliCommit    string
		helperVer, helperSHA string
		want                 resultKind
	}{
		{"goreleaser vs git-describe tag", "1.2.3", "abc1234def5678", "v1.2.3", "abc1234", kindPass},
		{"release, different commit", "v1.2.3", "abc1234", "v1.2.3", "fff9999", kindFail},
		{"release, older helper", "v1.2.3", "abc1234", "v1.2.2", "abc1234", kindFail},
		{"dev build skew", "v1.2.3-4-gabc1234", "abc1234", "v1.2.3", "def5678", kindWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setCLIVersion(t, tc.cliVer, tc.cliCommit)
			r := checkHelperVersion(fakeHelper(t, tc.helperVer, tc.helperSHA))
			if kind(r) != tc.want {
				t.Fatalf("kind = %v, want %v (%+v)", kind(r), tc.want, r)
			}
		})
	}
}

// TestCheckHelperVersion_Unrunnable: a helper whose --version cannot be read
// is unverifiable. A release CLI enforces version matching, so that fails; a
// dev build only warns, matching the mismatch policy.
func TestCheckHelperVersion_Unrunnable(t *testing.T) {
	setCLIVersion(t, "v1.2.3", "abc1234")
	if r := checkHelperVersion(filepath.Join(t.TempDir(), "missing")); kind(r) != kindFail {
		t.Fatalf("release build: kind = %v, want fail (%+v)", kind(r), r)
	}
	setCLIVersion(t, "v1.2.3-4-gabc1234", "abc1234")
	if r := checkHelperVersion(filepath.Join(t.TempDir(), "missing")); kind(r) != kindWarn {
		t.Fatalf("dev build: kind = %v, want warn (%+v)", kind(r), r)
	}
}

// TestExternalHelperResult: a configured external helper that would be refused
// on real use (release-CLI version mismatch) must fail, not pass; a dev-build
// skew is advisory.
func TestExternalHelperResult(t *testing.T) {
	setCLIVersion(t, "v1.2.3", "abc1234")
	releaseErr := privilege.CompareHelperVersion("v1.2.2", "abc1234")
	setCLIVersion(t, "v1.2.3-4-gabc1234", "abc1234")
	devErr := privilege.CompareHelperVersion("v1.2.3", "def5678")

	cases := []struct {
		name string
		err  error
		want resultKind
	}{
		{"healthy", nil, kindPass},
		{"not answering", errors.New("helper ping failed: connection refused"), kindFail},
		{"release version mismatch", releaseErr, kindFail},
		{"dev version skew", devErr, kindWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := externalHelperResult("/run/abox/helper.sock", tc.err)
			if kind(r) != tc.want {
				t.Fatalf("kind = %v, want %v (%+v)", kind(r), tc.want, r)
			}
			if tc.err != nil && r.Hint == "" {
				t.Error("non-passing result must carry a hint")
			}
		})
	}
}
