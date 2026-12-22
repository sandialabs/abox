//go:build linux

package privilege

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// envRealIptables opts in to the tests in this file, which run the helper's
// egress rules through the real iptables and send real packets at them. They
// need root and rewrite the firewall, so they also insist on a network
// namespace of their own with nothing in it. Run them with:
//
//	go test -c -o /tmp/privilege.test ./internal/privilege
//	sudo unshare -n env ABOX_TEST_REAL_IPTABLES=1 /tmp/privilege.test -test.run TestRealIptables -test.v
const envRealIptables = "ABOX_TEST_REAL_IPTABLES"

const (
	realGuestAddr = "10.20.30.250"
	realFarHost   = "198.18.77.1" // 198.18.0.0/15 is reserved for benchmarking
	realFarAddr   = "198.18.77.2"
	realGuestNS   = "aboxtestg"
	realFarNS     = "aboxtestf"
)

func realRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// realNet builds, inside the empty namespace the test runs in: a bridge with
// the instance's name and gateway address, a "guest" namespace attached to it,
// a "far" namespace on a separate link for the host to forward to, and
// listeners standing in for the host's sshd and the two filters.
func realNet(t *testing.T) (hostV6 string) {
	t.Helper()
	if os.Getenv(envRealIptables) != "1" || os.Geteuid() != 0 {
		t.Skipf("needs root in a throwaway network namespace and %s=1 (see the comment on it)", envRealIptables)
	}
	if links := strings.TrimSpace(realRun(t, "ip", "-o", "link", "show")); strings.Count(links, "\n") != 0 || !strings.Contains(links, " lo:") {
		t.Fatalf("this network namespace is not empty; refusing to rewrite its firewall. Run under `unshare -n`.\n%s", links)
	}
	t.Cleanup(func() {
		for _, ns := range []string{realGuestNS, realFarNS} {
			_ = exec.Command("ip", "netns", "del", ns).Run()
		}
	})
	realRun(t, "ip", "link", "set", "lo", "up")
	realRun(t, "ip", "link", "add", testBridge, "type", "bridge")
	realRun(t, "ip", "addr", "add", testGateway+"/24", "dev", testBridge)
	realRun(t, "ip", "link", "set", testBridge, "up")

	for _, n := range []struct{ ns, host, peer, hostAddr, addr, via string }{
		{realGuestNS, "vetg-h", "vetg-g", "", realGuestAddr + "/24", testGateway},
		{realFarNS, "vetf-h", "vetf-g", realFarHost + "/30", realFarAddr + "/30", realFarHost},
	} {
		realRun(t, "ip", "netns", "add", n.ns)
		realRun(t, "ip", "link", "add", n.host, "type", "veth", "peer", "name", n.peer)
		realRun(t, "ip", "link", "set", n.peer, "netns", n.ns)
		if n.hostAddr == "" {
			realRun(t, "ip", "link", "set", n.host, "master", testBridge)
		} else {
			realRun(t, "ip", "addr", "add", n.hostAddr, "dev", n.host)
		}
		realRun(t, "ip", "link", "set", n.host, "up")
		in := func(args ...string) { realRun(t, append([]string{"ip", "netns", "exec", n.ns}, args...)...) }
		in("ip", "link", "set", "lo", "up")
		in("ip", "addr", "add", n.addr, "dev", n.peer)
		in("ip", "link", "set", n.peer, "up")
		in("ip", "route", "add", "default", "via", n.via)
	}
	realRun(t, "sysctl", "-qw", "net.ipv4.ip_forward=1")

	// Stand-ins for the host's sshd (which the guest must not reach) and the DNS
	// and HTTP filters (which it must), on every address, IPv6 included.
	for _, port := range []string{"22", testDNSPort, testHTTPPort} {
		l, err := net.Listen("tcp", ":"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}

	// The bridge's link-local address, as the guest writes it. It only leaves
	// "tentative" after duplicate address detection (waited for below).
	for f := range strings.FieldsSeq(realRun(t, "ip", "-6", "-o", "addr", "show", "dev", testBridge, "scope", "link")) {
		if strings.HasPrefix(f, "fe80:") {
			addr, _, _ := strings.Cut(f, "/")
			hostV6 = addr + "%vetg-g"
		}
	}
	if hostV6 == "" {
		t.Fatal("the bridge has no IPv6 link-local address")
	}
	// New IPv6 addresses are unusable until duplicate address detection has
	// finished, a second or two after the links come up.
	for deadline := time.Now().Add(15 * time.Second); !guestReaches(hostV6, "22"); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the guest never reached %s over IPv6, with no rules installed", hostV6)
		}
	}
	return hostV6
}

// guestReaches reports whether the guest namespace can open a TCP connection.
func guestReaches(host, port string) bool {
	return exec.Command("ip", "netns", "exec", realGuestNS, "timeout", "3",
		"bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/%s/%s", host, port)).Run() == nil
}

func guestPings(addr string) bool {
	return exec.Command("ip", "netns", "exec", realGuestNS, "ping", "-c", "1", "-W", "2", addr).Run() == nil
}

// TestRealIptables runs Apply, Verify and Remove against the real iptables and
// ip6tables and checks what a guest on the bridge can then reach.
func TestRealIptables(t *testing.T) {
	hostV6 := realNet(t)
	if err := ResolveCommands(); err != nil {
		t.Fatalf("ResolveCommands: %v", err)
	}
	s := &EgressServer{}
	ctx := context.Background()
	verify := func() bool {
		t.Helper()
		v, err := s.Verify(ctx, testEgressReq())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		return v.GetOk()
	}
	type probe struct {
		what    string
		reached func() bool
	}
	denied := []probe{
		{"the host's sshd", func() bool { return guestReaches(testGateway, "22") }},
		{"the host's sshd over IPv6", func() bool { return guestReaches(hostV6, "22") }},
		{"the HTTP filter's port on another host address", func() bool { return guestReaches(realFarHost, testHTTPPort) }},
		{"the HTTP filter's port over IPv6", func() bool { return guestReaches(hostV6, testHTTPPort) }},
		{"an address beyond the host", func() bool { return guestPings(realFarAddr) }},
	}
	allowed := []probe{
		{"the HTTP filter", func() bool { return guestReaches(testGateway, testHTTPPort) }},
		{"DNS on the gateway (redirected to the DNS filter)", func() bool { return guestReaches(testGateway, testGuestDNS) }},
		{"the gateway by ping", func() bool { return guestPings(testGateway) }},
	}
	sealed := func(when string) {
		t.Helper()
		for _, p := range denied {
			if p.reached() {
				t.Errorf("%s: the guest can reach %s", when, p.what)
			}
		}
		for _, p := range allowed {
			if !p.reached() {
				t.Errorf("%s: the guest cannot reach %s", when, p.what)
			}
		}
	}
	dump := func() string {
		return realRun(t, "iptables-save") + realRun(t, "ip6tables-save")
	}

	// Control: with no rules, everything on the denied list is reachable, so
	// "sealed" below is the rules' doing. (DNS on port 53 is not: nothing
	// listens there until the redirect exists.)
	for _, p := range denied {
		if !p.reached() {
			t.Fatalf("control: without any rules the guest cannot reach %s; the probe proves nothing", p.what)
		}
	}
	if verify() {
		t.Error("Verify reports rules in force before Apply")
	}

	if _, err := s.Apply(ctx, testEgressReq()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !verify() {
		t.Errorf("Verify is false straight after Apply\n%s", dump())
	}
	sealed("after Apply")

	// A second Apply changes nothing.
	before := dump()
	if _, err := s.Apply(ctx, testEgressReq()); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if after := dump(); stripCounters(after) != stripCounters(before) {
		t.Errorf("a second Apply changed the ruleset\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// Another program puts an accept-all above abox's jumps in the filter
	// table. The mangle copy still holds, with no repair.
	for _, fam := range []string{"iptables", "ip6tables"} {
		for _, chain := range []string{chainINPUT, chainFORWARD} {
			realRun(t, fam, "-w", "-I", chain, "1", "-j", targetACCEPT)
		}
	}
	sealed("with an accept-all above the filter jumps")
	if !verify() {
		t.Error("Verify is false with rules merely inserted above abox's")
	}

	// And it is the mangle copy that holds it: without the mangle jumps, the
	// accept-all lets the guest through, and Verify notices they are gone.
	for _, fam := range []string{"iptables", "ip6tables"} {
		for _, c := range []chainSpec{mangleInputChain, mangleForwardChain} {
			realRun(t, append([]string{fam}, c.on(testBridge).JumpArgs("-D")...)...)
		}
	}
	for _, p := range denied {
		if !p.reached() {
			t.Errorf("without the mangle jumps and under an accept-all, the guest still cannot reach %s: something else is blocking it", p.what)
		}
	}
	if verify() {
		t.Error("Verify still reports rules in force with the mangle jumps deleted")
	}

	// Apply repairs it.
	if _, err := s.Apply(ctx, testEgressReq()); err != nil {
		t.Fatalf("repairing Apply: %v", err)
	}
	if !verify() {
		t.Errorf("Verify is false after the repairing Apply\n%s", dump())
	}
	sealed("after the repairing Apply")

	// Remove takes out everything of abox's and nothing else.
	if _, err := s.Remove(ctx, testEgressReq()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	left := dump()
	if strings.Contains(left, "ABOX") || strings.Contains(left, testBridge) {
		t.Errorf("Remove left rules behind:\n%s", left)
	}
	if n := strings.Count(left, "-A INPUT -j ACCEPT") + strings.Count(left, "-A FORWARD -j ACCEPT"); n != 4 {
		t.Errorf("Remove touched rules that were not abox's: %d of the 4 accept-all rules remain\n%s", n, left)
	}
	if _, err := s.Remove(ctx, testEgressReq()); err != nil {
		t.Errorf("a second Remove failed: %v", err)
	}
}

// stripCounters drops the packet counters and comment lines (which carry a
// timestamp) from an iptables-save listing.
func stripCounters(save string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(save, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, ":") {
			line, _, _ = strings.Cut(line, " [")
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
