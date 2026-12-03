package factory

import (
	"bytes"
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
