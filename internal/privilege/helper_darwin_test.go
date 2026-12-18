//go:build darwin

package privilege

import (
	"errors"
	"strings"
	"testing"
)

// stubPfctlQuery replaces pfctlQuery with canned output keyed by the joined
// argument list. An unknown query fails the test.
func stubPfctlQuery(t *testing.T, responses map[string]string, failOn string) {
	t.Helper()
	orig := pfctlQuery
	t.Cleanup(func() { pfctlQuery = orig })
	pfctlQuery = func(args ...string) (string, error) {
		key := strings.Join(args, " ")
		if failOn != "" && key == failOn {
			return "", errors.New("boom")
		}
		out, ok := responses[key]
		if !ok {
			t.Fatalf("unexpected pfctl query %q", key)
		}
		return out, nil
	}
}

func TestPfServerAnchorsArePerUser(t *testing.T) {
	a := newPfServer(501).anchorFor("dev")
	b := newPfServer(502).anchorFor("dev")
	if a == b {
		t.Fatalf("two users' same-named instances share anchor %q", a)
	}
	if a != "abox/u501_dev" {
		t.Errorf("anchorFor = %q, want abox/u501_dev", a)
	}
}

func TestParseChildAnchors(t *testing.T) {
	out := "  abox/u501_dev\n  abox/legacy\nabox\n  abox/u501_dev/nested\n  com.apple/250.ApplicationFirewall\n\n"
	got := parseChildAnchors(out)
	want := []string{"abox/u501_dev", "abox/legacy"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("parseChildAnchors = %v, want %v", got, want)
	}
}

func TestRulesReferenceSubnet(t *testing.T) {
	out := "block drop quick inet from 192.168.64.0/24 to any\n"
	if !rulesReferenceSubnet(out, "192.168.64.0/24") {
		t.Error("exact subnet token must match")
	}
	if rulesReferenceSubnet("block drop quick inet from 10.0.0.0/24 to any", "0.0.0.0/24") {
		t.Error("substring of a different subnet must not match")
	}
}

func TestRequireSubnetUnclaimed(t *testing.T) {
	const own = "abox/u501_dev"
	const subnet = "192.168.64.0/24"

	t.Run("only own anchor holds subnet", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{
			"-a abox -s Anchors": "  abox/u501_dev\n",
		}, "")
		if err := requireSubnetUnclaimed(own, subnet); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("other user's anchor on the same subnet is refused", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{
			"-a abox -s Anchors":        "  abox/u501_dev\n  abox/u502_dev\n",
			"-a abox/u502_dev -s rules": "block drop quick inet from 192.168.64.0/24 to any\n",
		}, "")
		err := requireSubnetUnclaimed(own, subnet)
		if err == nil || !strings.Contains(err.Error(), "abox/u502_dev") {
			t.Fatalf("err = %v, want refusal naming the conflicting anchor", err)
		}
	})

	t.Run("rdr-only claim is refused", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{
			"-a abox -s Anchors":      "  abox/u502_x\n",
			"-a abox/u502_x -s rules": "",
			"-a abox/u502_x -s nat":   "rdr pass inet proto udp from 192.168.64.0/24 to any port = 53 -> 127.0.0.1 port 5353\n",
		}, "")
		if err := requireSubnetUnclaimed(own, subnet); err == nil {
			t.Fatal("want refusal for an rdr rule keyed on the subnet")
		}
	})

	t.Run("legacy anchor conflict carries a stop hint", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{
			"-a abox -s Anchors":   "  abox/dev\n",
			"-a abox/dev -s rules": "block drop quick inet from 192.168.64.0/24 to any\n",
		}, "")
		err := requireSubnetUnclaimed(own, subnet)
		if err == nil || !strings.Contains(err.Error(), "abox stop") {
			t.Fatalf("err = %v, want legacy-anchor hint", err)
		}
	})

	t.Run("other anchors on different subnets are fine", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{
			"-a abox -s Anchors":        "  abox/u502_dev\n",
			"-a abox/u502_dev -s rules": "block drop quick inet from 192.168.65.0/24 to any\n",
			"-a abox/u502_dev -s nat":   "",
		}, "")
		if err := requireSubnetUnclaimed(own, subnet); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("listing failure fails closed", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{}, "-a abox -s Anchors")
		if err := requireSubnetUnclaimed(own, subnet); err == nil {
			t.Fatal("want fail-closed error when anchors cannot be listed")
		}
	})

	t.Run("invalid subnet rejected", func(t *testing.T) {
		stubPfctlQuery(t, map[string]string{}, "")
		if err := requireSubnetUnclaimed(own, "192.168.64.5/24"); err == nil {
			t.Fatal("want error for non-canonical subnet")
		}
	})
}
