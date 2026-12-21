//go:build linux

package privilege

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files under testdata")

// TestEgressCommandSequence pins every mutating iptables and ip6tables command
// that a fresh Apply and the following Remove issue, in order. The rules are
// the security boundary, so a change to what is installed, or to the order it
// is installed in, has to show up as a diff of the golden file.
func TestEgressCommandSequence(t *testing.T) {
	f := installFakeIptables(t)
	s := &EgressServer{}
	var b strings.Builder
	section := func(title string) {
		for _, fam := range []struct {
			name  string
			calls *[][]string
		}{{"iptables", &f.runCalls}, {"ip6tables", &f.v6RunCalls}} {
			b.WriteString("# " + title + ": " + fam.name + "\n")
			for _, c := range *fam.calls {
				b.WriteString(strings.Join(c, " ") + "\n")
			}
			*fam.calls = nil
		}
	}
	if _, err := s.Apply(context.Background(), testEgressReq()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	section("Apply")
	if _, err := s.Remove(context.Background(), testEgressReq()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	section("Remove")

	golden := filepath.Join("testdata", "egress_sequence.golden")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if got := b.String(); got != string(want) {
		t.Errorf("command sequence changed (run with -update if intended):\n got:\n%s\nwant:\n%s", got, want)
	}
}
