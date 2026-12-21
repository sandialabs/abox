//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/rpc"
)

// The tests in this file break host firewall configuration on purpose and put
// it back. They run only in the disposable VM's second phase (EnvDestructive),
// in source order, least invasive first, and TestNestedHost stops at the first
// failure because the machine is then in an unknown state.

// saveFirewall snapshots both iptables families and restores them when the
// test ends, whatever the test did in between.
func saveFirewall(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, fam := range []string{"iptables", "ip6tables"} {
		out, err := exec.Command("sudo", "-n", fam+"-save").Output()
		if err != nil {
			t.Fatalf("%s-save: %v", fam, err)
		}
		file := filepath.Join(dir, fam+".rules")
		if err := os.WriteFile(file, out, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			in, err := os.Open(file)
			if err != nil {
				t.Errorf("%s-restore: %v", fam, err)
				return
			}
			defer in.Close()
			cmd := exec.Command("sudo", "-n", fam+"-restore")
			cmd.Stdin = in
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s-restore: %v %s", fam, err, out)
			}
		})
	}
}

// enforcementActive reports whether doctor's egress enforcement check passes.
func enforcementActive(env *testEnv, name string) (bool, string) {
	out := env.run("doctor", name, "--plain").Stdout
	line := doctorLine(out, "Egress enforcement active")
	return strings.HasPrefix(line, "✓"), line
}

// fakeGuest is a network namespace attached to an instance's bridge with an
// address in its subnet, standing in for a guest: the host firewall rules
// match on the bridge, so they apply to it (the nwfilter, bound to the VM's
// tap device, does not).
type fakeGuest struct {
	ns   string
	peer string // the namespace's end of the veth pair
}

func newFakeGuest(t *testing.T, inst *config.Instance) *fakeGuest {
	t.Helper()
	ns := fmt.Sprintf("aboxe2e%d", time.Now().UnixNano()%100000)
	host, peer := "ve"+ns[7:]+"h", "ve"+ns[7:]+"g"
	addr := strings.TrimSuffix(inst.Gateway, ".1") + ".250/24"
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "ip", "link", "del", host).Run()
		_ = exec.Command("sudo", "-n", "ip", "netns", "del", ns).Run()
	})
	asRoot(t, "ip", "netns", "add", ns)
	asRoot(t, "ip", "link", "add", host, "type", "veth", "peer", "name", peer)
	asRoot(t, "ip", "link", "set", peer, "netns", ns)
	asRoot(t, "ip", "link", "set", host, "master", inst.Bridge, "up")
	g := &fakeGuest{ns: ns, peer: peer}
	asRoot(t, g.cmd("ip", "addr", "add", addr, "dev", peer)...)
	asRoot(t, g.cmd("ip", "link", "set", peer, "up")...)
	asRoot(t, g.cmd("ip", "link", "set", "lo", "up")...)
	asRoot(t, g.cmd("ip", "route", "add", "default", "via", inst.Gateway)...)
	return g
}

// cmd is the argument vector, for sudo, that runs a command in the namespace.
func (g *fakeGuest) cmd(args ...string) []string {
	return append([]string{"ip", "netns", "exec", g.ns}, args...)
}

// reach reports whether a TCP connection from the namespace to host:port is
// accepted.
func (g *fakeGuest) reach(host string, port int) bool {
	args := append([]string{"-n"}, g.cmd("timeout", "3", "bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", host, port))...)
	return exec.Command("sudo", args...).Run() == nil
}

// pings reports whether the namespace gets an echo reply from addr.
func (g *fakeGuest) pings(addr string) bool {
	args := append([]string{"-n"}, g.cmd("ping", "-c", "1", "-W", "2", addr)...)
	return exec.Command("sudo", args...).Run() == nil
}

// bridgeLinkLocal returns the host's IPv6 link-local address on the bridge as
// the fake guest has to write it (with its own interface as the zone), or ""
// when the bridge has none: libvirt turns IPv6 off on the bridge of a network
// defined without an IPv6 address, and then there is no IPv6 path to the host
// to probe.
func (g *fakeGuest) bridgeLinkLocal(t *testing.T, bridge string) string {
	t.Helper()
	fields := strings.Fields(asRoot(t, "ip", "-6", "-o", "addr", "show", "dev", bridge, "scope", "link"))
	for i, f := range fields {
		if f == "inet6" && i+1 < len(fields) {
			addr, _, _ := strings.Cut(fields[i+1], "/")
			return addr + "%" + g.peer
		}
	}
	return ""
}

// beyondHost gives the host somewhere to forward to: a second namespace on its
// own link, with IPv4 forwarding switched on. It returns that namespace's
// address. Nothing an abox guest sends is ever forwarded, so a fake guest that
// gets an echo reply from this address has got past the FORWARD deny.
func beyondHost(t *testing.T) string {
	t.Helper()
	// 198.18.0.0/15 is reserved for benchmarking, so it collides with nothing.
	const hostAddr, farAddr = "198.18.77.1", "198.18.77.2"
	ns := fmt.Sprintf("aboxe2ef%d", time.Now().UnixNano()%100000)
	host, peer := "vf"+ns[8:]+"h", "vf"+ns[8:]+"g"
	forwarding := strings.TrimSpace(asRoot(t, "sysctl", "-n", "net.ipv4.ip_forward"))
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "sysctl", "-qw", "net.ipv4.ip_forward="+forwarding).Run()
		_ = exec.Command("sudo", "-n", "ip", "link", "del", host).Run()
		_ = exec.Command("sudo", "-n", "ip", "netns", "del", ns).Run()
	})
	asRoot(t, "ip", "netns", "add", ns)
	asRoot(t, "ip", "link", "add", host, "type", "veth", "peer", "name", peer)
	asRoot(t, "ip", "link", "set", peer, "netns", ns)
	asRoot(t, "ip", "addr", "add", hostAddr+"/30", "dev", host)
	asRoot(t, "ip", "link", "set", host, "up")
	inNS := func(args ...string) { asRoot(t, append([]string{"ip", "netns", "exec", ns}, args...)...) }
	inNS("ip", "addr", "add", farAddr+"/30", "dev", peer)
	inNS("ip", "link", "set", peer, "up")
	inNS("ip", "link", "set", "lo", "up")
	inNS("ip", "route", "add", "default", "via", hostAddr)
	asRoot(t, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	return farAddr
}

// TestInGuestDestructiveFirewallDrift damages the host firewall under a
// running instance and checks two things.
//
// Enforcement does not depend on where abox's rules sit: when another program
// puts rules above them (an accept-all, libvirtd re-inserting its chains, UFW),
// a stand-in guest on the bridge still cannot reach the host's sshd, with no
// repair in between. The deny is also installed in the mangle table, which
// those rules cannot pre-empt. The same is checked for an address beyond the
// host (the FORWARD deny) and, where the bridge has an IPv6 address, for the
// host's sshd over IPv6.
//
// That "cannot reach" is the firewall's doing and not an accident of the setup
// is shown once, with the whole ruleset flushed: then all of them are reachable.
//
// When the rules are actually gone, doctor reports enforcement as failed and
// `abox start` on the running instance puts them back.
func TestInGuestDestructiveFirewallDrift(t *testing.T) {
	requireDestructive(t)
	leakCheck(t)
	saveFirewall(t)
	env := newTestEnv(t)
	installRunnerBlankBase(t)
	name := nestedName("fwd")
	diagnoseOnFailure(t, env, name)
	mustOK(t, "create", createEmulated(t, env, name, emulationTemplate(t, env), ""))
	mustOK(t, "start", env.runWithTimeout(longTimeout, "start", "--no-wait", name))
	inst, _, err := config.Load(name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	guest := newFakeGuest(t, inst)
	reach := guest.reach
	far := beyondHost(t)
	hostV6 := guest.bridgeLinkLocal(t, inst.Bridge)
	if hostV6 == "" {
		t.Logf("%s has no IPv6 address, so there is no IPv6 path to the host to probe", inst.Bridge)
	}

	// sealed is the security half: the guest cannot reach the host's sshd, over
	// either address family, or anything beyond the host.
	sealed := func(t *testing.T, when string) {
		t.Helper()
		if reach(inst.Gateway, 22) {
			t.Errorf("%s: a guest on the bridge can reach the host's sshd\n%s", when, firewallDump())
		}
		if hostV6 != "" && reach(hostV6, 22) {
			t.Errorf("%s: a guest on the bridge can reach the host's sshd over IPv6\n%s", when, firewallDump())
		}
		if guest.pings(far) {
			t.Errorf("%s: a guest on the bridge can reach %s, beyond the host\n%s", when, far, firewallDump())
		}
	}
	// unsealed is the control for sealed: with no firewall at all, every one of
	// those is reachable, so sealed passing means the rules are what stops them.
	unsealed := func(t *testing.T, when string) {
		t.Helper()
		if !reach(inst.Gateway, 22) {
			t.Errorf("control, %s: the host's sshd is not reachable from the bridge even without a firewall", when)
		}
		if hostV6 != "" && !reach(hostV6, 22) {
			t.Errorf("control, %s: the host's sshd is not reachable over IPv6 even without a firewall", when)
		}
		if !guest.pings(far) {
			t.Errorf("control, %s: %s is not reachable through the host even without a firewall", when, far)
		}
	}
	healthy := func(t *testing.T, when string) {
		t.Helper()
		if ok, line := enforcementActive(env.sub(t), name); !ok {
			t.Errorf("%s: doctor does not report enforcement active: %q\n%s", when, line, firewallDump())
		}
		if !reach(inst.Gateway, inst.HTTP.Port) {
			t.Errorf("%s: a guest on the bridge cannot reach the HTTP filter at %s:%d\n%s", when, inst.Gateway, inst.HTTP.Port, firewallDump())
		}
		sealed(t, when)
	}
	heal := func(t *testing.T) {
		t.Helper()
		mustOK(t, "start on the running instance", env.sub(t).runWithTimeout(longTimeout, "start", "--no-wait", name))
	}
	healthy(t, "before any damage")
	if t.Failed() {
		t.Fatal("the baseline is not healthy; nothing below would mean anything")
	}

	acceptAbove := [][]string{}
	for _, fam := range []string{"iptables", "ip6tables"} {
		for _, chain := range []string{"INPUT", "FORWARD"} {
			acceptAbove = append(acceptAbove, []string{fam, "-w", "-I", chain, "1", "-j", "ACCEPT"})
		}
	}
	for _, c := range []struct {
		name   string
		damage [][]string
		// removes: the damage deletes abox's rules, so doctor has to notice and
		// only `abox start` restores them. Otherwise it only adds or reorders
		// rules, and everything must keep working with no repair.
		removes bool
		// open: the damage leaves no firewall at all (see unsealed).
		open bool
	}{
		{"flush-input", [][]string{{"iptables", "-w", "-F", "INPUT"}}, true, false},
		{"flush-ruleset", [][]string{{"nft", "flush", "ruleset"}}, true, true},
		{"libvirtd-restart", [][]string{{"systemctl", "restart", "libvirtd"}}, false, false},
		// Left in place for the UFW steps below.
		{"accept-above", acceptAbove, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, cmd := range c.damage {
				asRoot(t, cmd...)
			}
			ok, line := enforcementActive(env.sub(t), name)
			t.Logf("after the damage doctor says: %q", line)
			if c.open {
				unsealed(t, "after "+c.name)
			}
			if c.removes {
				if ok {
					t.Errorf("doctor still reports enforcement active after %v", c.damage)
				}
			} else {
				healthy(t, "after the damage, before any repair")
			}
			heal(t)
			healthy(t, "after repair")
		})
	}

	t.Run("ufw", func(t *testing.T) {
		ufw, ok := sbinPath("ufw")
		if !ok {
			if _, err := exec.LookPath("apt-get"); err == nil {
				t.Fatal("ufw is not installed; nestedHostScript installs it on apt hosts")
			}
			t.Skip("no ufw on this host")
		}
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", ufw, "--force", "disable").Run() })
		// Keep the session this test runs over. It also gives UFW a rule that
		// accepts exactly what the guest must not reach.
		asRoot(t, ufw, "allow", "22/tcp")
		for _, step := range [][]string{{"--force", "enable"}, {"reload"}} {
			what := "`ufw " + strings.Join(step, " ") + "`"
			asRoot(t, append([]string{ufw}, step...)...)
			_, line := enforcementActive(env.sub(t), name)
			t.Logf("after %s doctor says: %q", what, line)
			sealed(t, "after "+what+", before any repair")
			heal(t)
			healthy(t, "after "+what+" and repair")
		}
	})
}

// sbinPath finds an administrative binary, which on some distributions is not
// on an ordinary user's PATH.
func sbinPath(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range []string{"/usr/sbin", "/sbin"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return filepath.Join(dir, name), true
		}
	}
	return "", false
}

// freshHelper starts a privilege helper for the runner now, so it resolves
// its iptables binaries from the host as the test has just arranged it (the
// suite's shared helper resolved them at startup).
func freshHelper(t *testing.T, env *testEnv) (rpc.EgressClient, func()) {
	t.Helper()
	socket := filepath.Join(config.RuntimeDirOr(os.TempDir()), fmt.Sprintf("abox-e2e-var-%d.sock", time.Now().UnixNano()%1000000))
	token := startSudoHelper(t, env.aboxBinary, socket, os.Getuid(), "")
	conn, err := rpc.UnixDial(socket)
	if err != nil {
		t.Fatalf("dial helper: %v", err)
	}
	return rpc.NewEgressClientWithToken(conn, token), func() { _ = conn.Close() }
}

// TestInGuestDestructiveIPTablesVariants runs the helper's egress rules
// against firewall setups a developer's machine does not have:
//
//   - IPv6 is live but ip6tables is missing: apply must fail and leave no
//     IPv4 rules behind, rather than run a guest with IPv6 unfiltered;
//   - IPv6 is disabled and ip6tables is missing: apply proceeds;
//   - iptables points at the legacy backend: apply, verify and remove work
//     and leave nothing behind.
func TestInGuestDestructiveIPTablesVariants(t *testing.T) {
	requireDestructive(t)
	leakCheck(t)
	saveFirewall(t)
	env := newTestEnv(t)
	instance := nestedName("ipv")
	bridge := config.GenerateBridgeName(os.Getuid(), instance)
	req := &rpc.EgressReq{
		Bridge: bridge, Instance: instance,
		DnsPort: 47053, HttpPort: 47080, GuestDnsPort: 53, Gateway: "10.10.239.1",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rulesFor := func(save string) string {
		out, _ := exec.Command("sudo", "-n", save).Output()
		var hits []string
		for line := range strings.SplitSeq(string(out), "\n") {
			if strings.Contains(line, bridge) {
				hits = append(hits, line)
			}
		}
		return strings.Join(hits, "\n")
	}
	cycle := func(t *testing.T, client rpc.EgressClient, save string) {
		t.Helper()
		if _, err := client.Apply(ctx, req); err != nil {
			t.Fatalf("apply: %v", err)
		}
		if v, err := client.Verify(ctx, req); err != nil || !v.GetOk() {
			t.Errorf("rules not in force after apply (err %v)", err)
		}
		if rulesFor(save) == "" {
			t.Errorf("%s shows no rule for %s after apply", save, bridge)
		}
		if _, err := client.Remove(ctx, req); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if left := rulesFor(save); left != "" {
			t.Errorf("%s still shows rules for %s after remove:\n%s", save, bridge, left)
		}
	}

	t.Run("ip6tables-missing", func(t *testing.T) {
		path, ok := sbinPath("ip6tables")
		if !ok {
			t.Skip("no ip6tables to hide")
		}
		asRoot(t, "mv", path, path+".e2e-hidden")
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "mv", path+".e2e-hidden", path).Run() })

		t.Run("ipv6-live", func(t *testing.T) {
			if data, _ := os.ReadFile("/proc/net/if_inet6"); len(strings.TrimSpace(string(data))) == 0 {
				t.Skip("IPv6 is not active on this host")
			}
			client, done := freshHelper(t, env)
			defer done()
			_, err := client.Apply(ctx, req)
			if err == nil {
				_, _ = client.Remove(ctx, req)
				t.Fatal("apply succeeded with IPv6 live and no ip6tables: IPv6 would be unfiltered")
			}
			if !strings.Contains(err.Error(), "ip6tables not found") {
				t.Errorf("apply failed for another reason: %v", err)
			}
			if left := rulesFor("iptables-save"); left != "" {
				t.Errorf("the failed apply left IPv4 rules behind:\n%s", left)
			}
		})

		t.Run("ipv6-disabled", func(t *testing.T) {
			for _, scope := range []string{"all", "default"} {
				asRoot(t, "sysctl", "-w", "net.ipv6.conf."+scope+".disable_ipv6=1")
				t.Cleanup(func() {
					_ = exec.Command("sudo", "-n", "sysctl", "-w", "net.ipv6.conf."+scope+".disable_ipv6=0").Run()
				})
			}
			if data, _ := os.ReadFile("/proc/net/if_inet6"); len(strings.TrimSpace(string(data))) != 0 {
				t.Skipf("IPv6 addresses remain after disabling it:\n%s", data)
			}
			client, done := freshHelper(t, env)
			defer done()
			cycle(t, client, "iptables-save")
		})
	})

	t.Run("iptables-legacy", func(t *testing.T) {
		if _, ok := sbinPath("iptables-legacy"); !ok {
			t.Skip("no iptables-legacy on this host")
		}
		if _, ok := sbinPath("update-alternatives"); !ok {
			t.Skip("no update-alternatives on this host")
		}
		for _, fam := range []string{"iptables", "ip6tables"} {
			current := strings.TrimSpace(asRoot(t, "update-alternatives", "--query", fam))
			var was string
			for line := range strings.SplitSeq(current, "\n") {
				if v, ok := strings.CutPrefix(line, "Value: "); ok {
					was = v
				}
			}
			asRoot(t, "update-alternatives", "--set", fam, "/usr/sbin/"+fam+"-legacy")
			if was != "" {
				t.Cleanup(func() { _ = exec.Command("sudo", "-n", "update-alternatives", "--set", fam, was).Run() })
			}
		}
		client, done := freshHelper(t, env)
		defer done()
		cycle(t, client, "iptables-legacy-save")
	})
}
