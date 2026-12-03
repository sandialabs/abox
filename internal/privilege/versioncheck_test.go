package privilege

import (
	"errors"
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

func TestCheckHelperVersion(t *testing.T) {
	const (
		release = "v1.2.3"
		dev     = "v1.2.3-4-gabc1234"
		commit  = "abc1234"
	)
	tests := []struct {
		name       string
		cliVersion string
		replyBody  string
		wantWarn   bool   // expect a *HelperVersionWarning
		wantErr    string // substring the error/warning must contain; empty means nil
	}{
		{"exact match", release, "pong v1.2.3 abc1234", false, ""},
		{"match ignoring goreleaser's missing v", release, "pong 1.2.3 abc1234", false, ""},
		{"dev exact match", dev, "pong v1.2.3-4-gabc1234 abc1234", false, ""},
		{"goreleaser full commit vs make short commit", release, "pong 1.2.3 abc1234ffffffffffffffffffffffffffffffff", false, ""},

		{"release vs release version mismatch", release, "pong v1.2.2 abc1234", false, "version mismatch"},
		{"release vs release commit mismatch", release, "pong v1.2.3 deadbee", false, "version mismatch"},
		{"release vs release prerelease", release, "pong v1.3.0-rc.1 deadbee", false, "version mismatch"},
		{"commit prefix too short", release, "pong v1.2.3 abc12", false, "version mismatch"},
		{"release CLI, bare pong", release, "pong", false, "reinstall the helper with 'make install-helper'"},
		{"release CLI, dev helper", release, "pong v1.2.3-1-gdeadbee deadbee", false, "version mismatch"},
		{"release CLI, dirty helper", release, "pong v1.2.3-dirty abc1234", false, "version mismatch"},
		{"release CLI, go build helper", release, "pong dev none", false, "version mismatch"},

		{"dev CLI, release helper", dev, "pong v1.2.3 abc1234", true, "version mismatch"},
		{"dev CLI, other dev helper", dev, "pong v1.2.3-5-gdef5678 def5678", true, "version mismatch"},
		{"dev CLI, bare pong", dev, "pong", true, "too old to report its version"},

		{"garbage reply", release, "not-a-pong at all", false, "unexpected ping reply"},
		{"garbage reply dev", dev, "not-a-pong at all", false, "unexpected ping reply"},
		{"too many fields", dev, "pong v1.2.3 abc1234 extra", false, "malformed ping reply"},
		{"empty reply", release, "", false, "unexpected ping reply"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setCLIVersion(t, tt.cliVersion, commit)
			err := CheckHelperVersion(tt.replyBody)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
			if _, isWarn := errors.AsType[*HelperVersionWarning](err); isWarn != tt.wantWarn {
				t.Errorf("warning = %v, want %v (err: %v)", isWarn, tt.wantWarn, err)
			}
		})
	}
}

func TestCheckHelperVersionMismatchMentionsBothSides(t *testing.T) {
	setCLIVersion(t, "v1.0.0", "cafef00")
	err := CheckHelperVersion("pong v9.9.9 deadbeef")
	if err == nil {
		t.Fatal("expected error for mismatched helper version")
	}
	for _, want := range []string{"v9.9.9", "deadbeef", version.Version, version.Commit, "make install-helper"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected error to contain %q, got %q", want, err.Error())
		}
	}
}

func TestIsReleaseVersion(t *testing.T) {
	for v, want := range map[string]bool{
		"v0.10.1":                  true,
		"0.10.1":                   true,
		"v1.0.0-rc.1":              true,
		"v0.10.0-1-gf626ec6":       false,
		"v0.10.1-dirty":            false,
		"v0.10.0-1-gf626ec6-dirty": false,
		"f626ec6":                  false, // `git describe --always` with no tags
		"dev":                      false,
		"":                         false,
	} {
		if got := isReleaseVersion(v); got != want {
			t.Errorf("isReleaseVersion(%q) = %v, want %v", v, got, want)
		}
	}
}
