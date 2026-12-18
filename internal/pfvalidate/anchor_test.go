package pfvalidate

import (
	"strings"
	"testing"
)

func TestAnchorName(t *testing.T) {
	if got, want := AnchorName(501, "dev"), "abox/u501_dev"; got != want {
		t.Errorf("AnchorName = %q, want %q", got, want)
	}
	// Different users' same-named instances never share an anchor.
	if AnchorName(501, "dev") == AnchorName(502, "dev") {
		t.Error("anchors for different uids must differ")
	}
	// Per-user names are disjoint from legacy names: no legacy instance can be
	// named like a per-user component because '_' is rejected.
	if err := ValidateInstanceName("u501_dev"); err == nil {
		t.Error("ValidateInstanceName must reject '_' so legacy anchors cannot collide")
	}
	if got, want := LegacyAnchorName("dev"), "abox/dev"; got != want {
		t.Errorf("LegacyAnchorName = %q, want %q", got, want)
	}

	long := strings.Repeat("a", 63)
	a := AnchorName(2147483647, long)
	component := strings.TrimPrefix(a, AnchorRoot+"/")
	if len(component) > maxAnchorComponent {
		t.Errorf("component %q is %d bytes, exceeds %d", component, len(component), maxAnchorComponent)
	}
	if strings.Contains(component, "/") {
		t.Errorf("component %q must not nest", component)
	}
	if b := AnchorName(2147483647, long[:62]+"b"); a == b {
		t.Error("truncated names for distinct instances must differ")
	}
	if AnchorName(2147483647, long) != a {
		t.Error("AnchorName must be deterministic")
	}
}

func TestIsUserAnchor(t *testing.T) {
	cases := []struct {
		uid    int
		anchor string
		want   bool
	}{
		{501, "abox/u501_dev", true},
		{50, "abox/u501_dev", false},
		{5, "abox/u50_dev", false},
		{501, "abox/dev", false},
		{501, "abox/u501", false},
		{501, "other/u501_dev", false},
	}
	for _, tc := range cases {
		if got := IsUserAnchor(tc.uid, tc.anchor); got != tc.want {
			t.Errorf("IsUserAnchor(%d, %q) = %v, want %v", tc.uid, tc.anchor, got, tc.want)
		}
	}
}
