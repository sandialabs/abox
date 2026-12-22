//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
)

// The nested-host tests run abox on a disposable machine: TestNestedHost boots
// an ordinary abox VM, turns it into a libvirt host, copies in the abox binary
// and this test binary, and runs the TestInGuest* tests inside it. Those tests
// create accounts, install a setuid helper and (the "destructive" ones)
// rewrite the firewall, none of which belongs on the machine running the
// suite. The instances they create run under QEMU software emulation from a
// blank disk and never boot, so the outer VM needs no nested virtualization.

// EnvNestedGuest, when "1", tells the test process that TestNestedHost started
// it inside the disposable VM. Only then do the TestInGuest* tests run.
// TestNestedHost sets it on the command it runs in the VM; it is not meant to
// be set by hand, and is not enough on its own (see disposableMarker).
const EnvNestedGuest = "ABOX_E2E_NESTED_GUEST"

// EnvDestructive, when "1", additionally enables the TestInGuestDestructive*
// tests, which break and restore host firewall configuration. Set by
// TestNestedHost for the second in-guest run, like EnvNestedGuest.
const EnvDestructive = "ABOX_E2E_DESTRUCTIVE"

// disposableMarker is a file TestNestedHost creates in the VM before it runs
// anything there. The in-guest tests refuse to run on a machine without it: an
// environment variable can be left exported in a shell or inherited by
// accident, and what these tests do (create accounts, install a setuid binary,
// flush the firewall) must not then happen to the machine running the suite.
const disposableMarker = "/etc/abox-e2e-disposable-machine"

// secondUser and thirdUser are accounts the in-guest tests create.
const (
	secondUser = "aboxe2e"
	thirdUser  = "aboxe2e2"
)

// requireGuest skips unless the process runs inside the disposable VM, and
// unless the libvirt backend is usable there.
func requireGuest(t *testing.T) {
	t.Helper()
	if os.Getenv(EnvNestedGuest) != "1" {
		t.Skip("runs only inside the VM that TestNestedHost boots")
	}
	if _, err := os.Stat(disposableMarker); err != nil {
		t.Fatalf("%s=1 but this machine is not the VM that TestNestedHost boots (%s: %v); "+
			"refusing to run tests that change the host. Unset %s.",
			EnvNestedGuest, disposableMarker, err, EnvNestedGuest)
	}
	skipIfBackendUnavailable(t)
	if backendUnderTest() != "libvirt" {
		t.Skip("nested-host tests target the libvirt backend")
	}
}

// requireDestructive is requireGuest plus the opt-in for tests that break host
// configuration.
func requireDestructive(t *testing.T) {
	t.Helper()
	requireGuest(t)
	if os.Getenv(EnvDestructive) != "1" {
		t.Skipf("breaks host firewall configuration; runs only with %s=1", EnvDestructive)
	}
}

// aboxRuleMarks pick abox's lines out of an iptables-save listing: its chains,
// and rules on its bridges. A rule in a built-in chain (the NAT redirect) names
// only the bridge, which is abx-<hash> now and was ab-<hash> or abox-<name>
// before v0.11.
var aboxRuleMarks = []string{"ABOX", "abx-", " ab-", " abox-"}

var iptablesCounters = regexp.MustCompile(`\[\d+:\d+\]`)

// hostState lists the shared host objects abox creates: its iptables and
// ip6tables chains and rules, and every libvirt domain, network and nwfilter.
func hostState(t *testing.T) []string {
	t.Helper()
	var state []string
	for _, tool := range []string{"iptables-save", "ip6tables-save"} {
		out, err := exec.Command("sudo", "-n", tool).Output()
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if slices.ContainsFunc(aboxRuleMarks, func(m string) bool { return strings.Contains(line, m) }) {
				state = append(state, tool+": "+iptablesCounters.ReplaceAllString(line, ""))
			}
		}
	}
	for _, list := range [][]string{
		{"list", "--all", "--name"},
		{"net-list", "--all", "--name"},
		{"nwfilter-list"},
	} {
		out, err := exec.Command("virsh", append([]string{"-c", "qemu:///system"}, list...)...).Output()
		if err != nil {
			t.Fatalf("virsh %s: %v", list[0], err)
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || strings.HasPrefix(line, "---") || f[0] == "UUID" {
				continue
			}
			state = append(state, "virsh "+list[0]+": "+f[len(f)-1])
		}
	}
	sort.Strings(state)
	return state
}

// leakCheck fails the test if, once its other cleanups have run, the host
// holds a firewall rule or libvirt object it did not hold when the test
// began. All in-guest tests share one machine, so a leftover has to be pinned
// on the test that made it, not discovered by a later one. Call it first, so
// its cleanup runs last.
func leakCheck(t *testing.T) {
	t.Helper()
	before := map[string]bool{}
	for _, s := range hostState(t) {
		before[s] = true
	}
	t.Cleanup(func() {
		var leaked []string
		for _, s := range hostState(t) {
			if !before[s] {
				leaked = append(leaked, s)
			}
		}
		if len(leaked) > 0 {
			t.Errorf("test left host state behind:\n  %s", strings.Join(leaked, "\n  "))
		}
	})
}

// inGuestTests are the tests each in-guest phase must report as passed. A
// test that is skipped or missing fails TestNestedHost: exit status alone is
// also zero for a skip or "no tests to run".
var (
	inGuestTests = []string{
		"TestInGuestHostSmoke",
		"TestInGuestExportAfterRun",
		"TestInGuestMultiUser",
		"TestInGuestSubnetConflict",
		"TestInGuestSetuidHelper",
		"TestInGuestHelperPeerUID",
		"TestInGuestHelperLeak",
		"TestInGuestLegacySalvage",
		"TestInGuestForeignInstanceDir",
	}
	inGuestDestructiveTests = []string{
		"TestInGuestDestructiveFirewallDrift",
		"TestInGuestDestructiveIPTablesVariants",
	}
	// inGuestOptionalSubtests may skip: they need software that not every
	// distribution has (the ufw one fails rather than skips where apt could
	// have installed it).
	inGuestOptionalSubtests = []string{
		"TestInGuestDestructiveFirewallDrift/ufw",
		"TestInGuestDestructiveIPTablesVariants/iptables-legacy",
		// Skips when the kernel keeps IPv6 addresses after being told to
		// disable it: the host's doing, and not the fail-closed case.
		"TestInGuestDestructiveIPTablesVariants/ip6tables-missing/ipv6-disabled",
	}
)

// TestNestedHost runs the TestInGuest* tests inside a disposable abox VM, so
// nothing they do touches the machine running the suite. The base image under
// test becomes the *host* distribution for the abox running inside, which is
// what makes this the host-distro axis of the e2e matrix.
//
// Both phases share the one VM: the ordinary tests first, each checking that it
// left nothing behind, then the destructive ones, which stop at the first
// failure because the machine is then in an unknown state.
func TestNestedHost(t *testing.T) {
	skipIfBackendUnavailable(t)
	skipIfNoConfiguredBaseImage(t)
	skipInShortMode(t)
	if backendUnderTest() != "libvirt" {
		t.Skip("nested-host tests target the libvirt backend")
	}

	env := newTestEnv(t)

	// Static builds, so they run whatever libc the guest has.
	tmp := t.TempDir()
	testBin := filepath.Join(tmp, "e2e.test")
	helperBin := filepath.Join(tmp, "abox-helper")
	// Not env.aboxBinary: that one may have been built with cgo (the matrix
	// runner's plain `go build` is), and then needs the build machine's glibc.
	aboxBin := filepath.Join(tmp, "abox")
	for _, args := range [][]string{
		{"test", "-c", "-tags", "e2e", "-o", testBin, "."},
		{"build", "-o", helperBin, "../cmd/abox-helper"},
		{"build", "-o", aboxBin, "../cmd/abox"},
	} {
		build := exec.Command("go", args...)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	inst := env.newTestInstance()
	inst.createWithArgs("--cpus", "2", "--memory", "3072", "--base", getBaseImage())
	inst.start()
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("SSH did not become available")
	}
	inst.waitForCloudInit()

	home := strings.TrimSpace(inst.ssh("pwd").Stdout)
	if !strings.HasPrefix(home, "/") {
		t.Fatalf("could not determine the guest home directory: %q", home)
	}
	// Layout mirrors the repo (abox and abox-helper next to an e2e dir) so the
	// guest's TestMain finds ../abox.
	dir := home + "/abox-e2e"
	if r := inst.ssh("mkdir", "-p", dir+"/e2e"); !r.Success() {
		t.Fatalf("mkdir in guest: %v %s", r.Err, r.Stderr)
	}
	env.mustRun("scp", aboxBin, inst.name+":"+dir+"/abox")
	env.mustRun("scp", helperBin, inst.name+":"+dir+"/abox-helper")
	env.mustRun("scp", testBin, inst.name+":"+dir+"/e2e/e2e.test")

	// Before anything is installed the machine is a bare one, which is the
	// only place check-deps can be seen failing for real.
	t.Run("check-deps-on-bare-host", func(t *testing.T) {
		r := inst.ssh(dir + "/abox check-deps")
		if r.Success() {
			t.Errorf("check-deps succeeded on a host without libvirt:\n%s", r.Stdout)
		}
		if out := r.Stdout + r.Stderr; !strings.Contains(out, "virsh") {
			t.Errorf("check-deps did not name the missing virsh:\n%s", out)
		}
	})

	// The provision script pins the RHEL-family repositories to these hosts:
	// their mirrorlists redirect to third-party mirrors, which are not allowed.
	for _, d := range []string{"*.ubuntu.com", "*.debian.org", "*.almalinux.org", "*.rockylinux.org", "*.fedoraproject.org"} {
		inst.allowlistAdd(d)
	}
	script := filepath.Join(tmp, "nested.sh")
	if err := os.WriteFile(script, []byte(nestedHostScript), 0o755); err != nil {
		t.Fatalf("write %s: %v", script, err)
	}
	// Registered after the instance, so it runs before the instance is removed.
	t.Cleanup(func() {
		if t.Failed() {
			dumpNestedHostDiagnostics(t, env, inst.name, dir)
		}
	})
	provision := func() {
		t.Helper()
		r := env.runStamped(longTimeout, "provision", inst.name, "-s", script)
		if !r.Success() {
			t.Fatalf("provision failed: %v\nstderr: %s\noutput, with the time each line arrived:\n%s", r.Err, r.Stderr, r.Stdout)
		}
	}
	provision()
	// wantsReboot asks the guest, and tells "no" apart from "could not ask".
	wantsReboot := func() bool {
		t.Helper()
		r := inst.ssh(fmt.Sprintf("if test -e %s; then echo REBOOT-WANTED; else echo REBOOT-NOT-WANTED; fi", nestedRebootFlag))
		switch {
		case strings.Contains(r.Stdout, "REBOOT-NOT-WANTED"):
			return false
		case strings.Contains(r.Stdout, "REBOOT-WANTED"):
			return true
		}
		t.Fatalf("could not check the guest for %s: %v\n%s%s", nestedRebootFlag, r.Err, r.Stdout, r.Stderr)
		return false
	}
	if wantsReboot() {
		t.Log("the provision script installed a new kernel; rebooting the VM into it")
		if r := inst.ssh("sudo", "touch", "/var/tmp/abox-e2e-rebooted"); !r.Success() {
			t.Fatalf("mark the reboot in the guest: %v %s", r.Err, r.Stderr)
		}
		env.mustRunWithTimeout(longTimeout, "stop", inst.name)
		inst.start()
		if !inst.waitForSSH(180 * time.Second) {
			t.Fatal("SSH did not come back after the reboot")
		}
		// The script fails this time if iptables still cannot load its extensions.
		provision()
	}

	// Mark the VM as the machine the in-guest tests may change (see
	// disposableMarker).
	if r := inst.ssh("sudo", "touch", disposableMarker); !r.Success() {
		t.Fatalf("mark the guest as disposable: %v %s", r.Err, r.Stderr)
	}

	// runPhase runs matching tests in the guest in a new SSH session (so the
	// provision script's libvirt group membership applies) and checks that
	// each expected test passed. The command is one string, so the remote
	// shell runs it verbatim.
	runPhase := func(t *testing.T, pattern, extraEnv, extraFlags string, want []string) {
		t.Helper()
		// A phase takes a minute or two. The in-guest timeout is the shorter
		// one, so a hang ends with the guest's goroutine dump and the output so
		// far, well inside the outer run's own timeout.
		//
		// The test binary writes to a file, not to the SSH channel: a process it
		// leaves behind (it starts a root helper through sudo) would otherwise
		// keep the channel open and this call would never return. Whatever is
		// left is listed after the output and fails the phase below. The
		// bracket keeps pgrep from matching the shell running this line.
		const leftoverMarker = "=== privilege helpers still running after the tests:"
		r := env.runWithTimeout(12*time.Minute, "ssh", inst.name, "--", fmt.Sprintf(
			"cd %s/e2e && { %s=1 %s ./e2e.test -test.run '%s' -test.v -test.timeout 10m %s >phase.log 2>&1 </dev/null; rc=$?; "+
				"cat phase.log; echo '%s'; pgrep -af '[p]rivilege-helper'; exit $rc; }",
			dir, EnvNestedGuest, extraEnv, pattern, extraFlags, leftoverMarker))
		t.Logf("in-guest output:\n%s", r.Stdout)
		if _, left, ok := strings.Cut(r.Stdout, leftoverMarker); !ok {
			t.Errorf("the in-guest run ended before listing leftover processes")
		} else if strings.TrimSpace(left) != "" {
			t.Errorf("the in-guest test run left a privilege helper running:\n%s", left)
		}
		// A skipped subtest still lets its parent pass. Only the subtests that
		// depend on optional software may skip; anything else that stops running
		// (say, because a base image changed) has to fail the phase, or the
		// check would disappear with the matrix still green.
		for line := range strings.SplitSeq(r.Stdout, "\n") {
			_, rest, ok := strings.Cut(line, "--- SKIP: ")
			if !ok || !strings.HasPrefix(line, "    ") {
				continue
			}
			name, _, _ := strings.Cut(rest, " ")
			if slices.Contains(inGuestOptionalSubtests, name) {
				t.Logf("NOT RUN in the guest: %s", strings.TrimSpace(line))
			} else {
				t.Errorf("%s was skipped in the guest; only %v may be", name, inGuestOptionalSubtests)
			}
		}
		for _, name := range want {
			if !strings.Contains(r.Stdout, "--- PASS: "+name+" ") {
				t.Errorf("%s did not pass in the guest (failed, skipped or not run)", name)
			}
		}
		if !r.Success() {
			t.Errorf("in-guest run failed: %v", r.Err)
		}
	}

	t.Run("in-guest", func(t *testing.T) {
		runPhase(t, "^TestInGuest", "", "", inGuestTests)
	})
	if t.Failed() {
		t.Fatal("skipping the destructive phase: an earlier step failed")
	}
	t.Run("in-guest-destructive", func(t *testing.T) {
		runPhase(t, "^TestInGuestDestructive", EnvDestructive+"=1", "-test.failfast", inGuestDestructiveTests)
	})
}

// nestedRebootFlag is the file nestedHostScript leaves in the guest when the
// VM has to be rebooted (into a newly installed kernel) before it can go on.
const nestedRebootFlag = "/var/tmp/abox-e2e-reboot"

// dumpNestedHostDiagnostics logs what the nested host itself knows about a
// failure: the outer suite otherwise sees only the host side of a provisioning
// session that died or a phase that hung. Each command is its own short SSH
// connection, so one that hangs does not take the rest with it.
func dumpNestedHostDiagnostics(t *testing.T, env *testEnv, name, dir string) {
	t.Helper()
	t.Logf("=== NESTED HOST DIAGNOSTICS: %s ===", name)
	for _, cmd := range []string{
		"date -u; uptime",
		"ip -br addr; ip route",
		"systemctl list-jobs --no-pager; systemctl --failed --no-pager",
		"ps -eo pid,ppid,user,lstart,etime,args --forest | tail -n 80",
		"ls -la /var/tmp/ /tmp/.abox-provision-ok-* 2>&1",
		// The in-guest run writes here, so a phase that was cut off at the
		// outer timeout still shows how far it got.
		"tail -n 300 " + dir + "/e2e/phase.log 2>&1",
		"sudo journalctl -b --no-pager -o short-precise | tail -n 400",
	} {
		r := env.runWithTimeout(60*time.Second, "ssh", name, "--", cmd)
		t.Logf("$ %s\n%s%s", cmd, r.Stdout, r.Stderr)
		if r.Err != nil {
			t.Logf("(%v)", r.Err)
		}
	}
	t.Logf("=== END NESTED HOST DIAGNOSTICS ===")
}

// nestedHostScript is the provision script that turns the outer VM into a
// libvirt host. Provision scripts run as root, with the HTTP filter as proxy.
// It is safe to run twice: when it has to install a new kernel it leaves
// nestedRebootFlag behind, and TestNestedHost reboots the VM and runs it again.
// See e2e/README.md for which branches have run where.
//
//nolint:dupword // a shell script: "fi" closing nested ifs repeats legitimately
const nestedHostScript = `#!/bin/bash
set -euo pipefail
rm -f /var/tmp/abox-e2e-reboot
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    # A freshly booted image may still hold the apt lock (apt-daily,
    # unattended-upgrades); wait for it instead of failing.
    apt_get() { apt-get -o DPkg::Lock::Timeout=180 "$@"; }
    apt_get update
    # dnsmasq-base is only a Recommends of libvirt-daemon-system, but libvirt
    # needs it to start any network with an <ip> element, as abox's are.
    apt_get install -y --no-install-recommends \
        qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients \
        dnsmasq-base genisoimage iptables nftables iproute2 iputils-ping openssh-client sshfs tcpdump \
        ufw
elif command -v dnf >/dev/null; then
    # The mirrorlist hands out third-party mirrors, which the allowlist does
    # not cover; use the distribution's own host instead.
    for f in /etc/yum.repos.d/almalinux*.repo /etc/yum.repos.d/rocky*.repo /etc/yum.repos.d/Rocky-*.repo; do
        [ -e "$f" ] || continue
        sed -i -E -e 's/^(mirrorlist=)/#\1/' -e 's/^# ?(baseurl=)/\1/' "$f"
    done
    # sshfs is only in EPEL, whose metalink has the same problem. Its other
    # repo files (testing, openh264) are not needed and are switched off.
    dnf install -y epel-release
    for f in /etc/yum.repos.d/epel*.repo; do
        [ "$f" = /etc/yum.repos.d/epel.repo ] || sed -i -E 's/^enabled=1/enabled=0/' "$f"
    done
    sed -i -E -e 's/^(metalink=)/#\1/' \
        -e 's|^# ?baseurl=https?://download\.example/pub/epel/|baseurl=https://dl.fedoraproject.org/pub/epel/|' \
        /etc/yum.repos.d/epel.repo
    # Some of these live in PowerTools (8) or CRB (9+), which are off by default.
    extra=()
    for r in powertools crb; do
        if dnf -q repolist --all | awk '{print $1}' | grep -qx "$r"; then
            extra+=("--enablerepo=$r")
        fi
    done
    # The nft-backed iptables is "iptables-nft" from EL9 on and plain "iptables"
    # on EL8.
    ipt=iptables-nft
    dnf -q info iptables-nft >/dev/null 2>&1 || ipt=iptables
    dnf install -y ${extra[@]+"${extra[@]}"} qemu-kvm qemu-img libvirt libvirt-client dnsmasq \
        xorriso "$ipt" nftables iproute iputils openssh-clients tcpdump fuse-sshfs
    # abox's rules use xtables matches and targets (udp, conntrack, REDIRECT)
    # through iptables-nft, which needs kernel modules that EL10 ships in
    # kernel-modules-extra, not in the cloud image. Try the rule abox needs; if
    # the kernel refuses it, get the modules.
    xtables_ok() {
        iptables -w -t nat -N ABOXE2EPROBE 2>/dev/null || iptables -w -t nat -F ABOXE2EPROBE
        local rc=0
        iptables -w -t nat -A ABOXE2EPROBE -p udp --dport 53 -j REDIRECT --to-ports 5353 || rc=$?
        iptables -w -t mangle -N ABOXE2EPROBE 2>/dev/null || iptables -w -t mangle -F ABOXE2EPROBE
        iptables -w -t mangle -A ABOXE2EPROBE -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || rc=$?
        iptables -w -t mangle -A ABOXE2EPROBE -p icmp -j RETURN || rc=$?
        iptables -w -t nat -F ABOXE2EPROBE; iptables -w -t nat -X ABOXE2EPROBE
        iptables -w -t mangle -F ABOXE2EPROBE; iptables -w -t mangle -X ABOXE2EPROBE
        if command -v ip6tables >/dev/null; then
            ip6tables -w -t mangle -N ABOXE2EPROBE 2>/dev/null || ip6tables -w -t mangle -F ABOXE2EPROBE
            ip6tables -w -t mangle -A ABOXE2EPROBE -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || rc=$?
            ip6tables -w -t mangle -F ABOXE2EPROBE; ip6tables -w -t mangle -X ABOXE2EPROBE
        fi
        return $rc
    }
    if ! xtables_ok; then
        echo "iptables cannot load its kernel extensions; installing kernel-modules-extra"
        if ! dnf install -y "kernel-modules-extra-$(uname -r)" || ! xtables_ok; then
            # The running kernel's build is no longer in the repositories (or its
            # modules did not help): take the current kernel with its modules
            # and have TestNestedHost reboot into it and run this script again.
            if [ -e /var/tmp/abox-e2e-rebooted ]; then
                echo "iptables still cannot load its kernel extensions after a kernel update and reboot" >&2
                exit 1
            fi
            dnf install -y kernel kernel-modules-extra
            touch /var/tmp/abox-e2e-reboot
        fi
    fi
else
    echo "no apt-get or dnf: unsupported host distribution" >&2
    exit 1
fi
usermod -aG libvirt "$ABOX_USER"
systemctl enable --now libvirtd
`

// TestInGuestHostSmoke is the single-user baseline on this host distribution:
// dependencies are satisfied, an instance can be created, started behind its
// filters, inspected, stopped and removed, and nothing is left behind.
func TestInGuestHostSmoke(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)

	mustOK(t, "check-deps", env.run("check-deps"))

	installRunnerBlankBase(t)
	name := nestedName("smk")
	diagnoseOnFailure(t, env, name)
	mustOK(t, "create", createEmulated(t, env, name, emulationTemplate(t, env), ""))
	if out := env.mustRun("list").Stdout; !strings.Contains(out, name) {
		t.Errorf("list does not show %s:\n%s", name, out)
	}

	mustOK(t, "start", env.runWithTimeout(longTimeout, "start", "--no-wait", name))
	dom, filter := domainAndFilter(name)
	assertHostSideHealthy(t, env, name, dom, filter)
	if out := env.mustRun("status", name).Stdout; !strings.Contains(out, "running") {
		t.Errorf("status does not report running:\n%s", out)
	}

	env.mustRun("stop", "--force", name)
	if s := virshState(dom); s != "shut off" {
		t.Errorf("domain %s is %q after stop, want shut off", dom, s)
	}
	env.mustRun("remove", "--force", name)
	if s := virshState(dom); !strings.Contains(s, "failed to get domain") && !strings.Contains(s, "Domain not found") {
		t.Errorf("domain %s still exists after remove: %q", dom, s)
	}
}

// domainAndFilter returns the runner's libvirt domain and nwfilter names for
// an instance.
func domainAndFilter(name string) (string, string) {
	return config.DomainNameFor(os.Getuid(), name), config.FilterNameFor(os.Getuid(), name)
}

// networkXML returns libvirt's definition of a network ("" if undefined).
func networkXML(bridge string) string {
	out, err := exec.Command("virsh", "-c", "qemu:///system", "net-dumpxml", bridge).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// undefineNetwork removes a network the way an out-of-band cleanup or the
// resource-name upgrade would, leaving the instance's recorded subnet free
// for someone else to claim.
func undefineNetwork(t *testing.T, bridge string) {
	t.Helper()
	_ = exec.Command("virsh", "-c", "qemu:///system", "net-destroy", bridge).Run()
	if out, err := exec.Command("virsh", "-c", "qemu:///system", "net-undefine", bridge).CombinedOutput(); err != nil {
		t.Fatalf("net-undefine %s: %v %s", bridge, err, out)
	}
}

// TestInGuestSubnetConflict forces the cross-user subnet conflict instead of
// racing for it. Two users' subnet allocations cannot be serialized (the
// data-dir lock is per user), so abox defines its network, re-checks every
// other defined network, and backs out and re-allocates on an overlap. Racing
// N creates would almost never hit that window and so would pass whether or
// not the handling works; here another user provably holds the subnet when
// the runner's start has to (re)create its network:
//
//   - auto-allocated subnet: start says so, moves to a free subnet and comes
//     up healthy, and the other user's network is untouched;
//   - user-chosen subnet: start refuses with guidance instead of moving it.
func TestInGuestSubnetConflict(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	other := newGuestUser(t, env, secondUser)
	installRunnerBlankBase(t)
	other.installBlankBase(t)
	tmpl := emulationTemplate(t, env)

	t.Run("auto-allocated", func(t *testing.T) {
		env := env.sub(t)
		name, otherName := nestedName("sca"), nestedName("scb")
		diagnoseOnFailure(t, env, name)
		mustOK(t, "runner's create", createEmulated(t, env, name, tmpl, ""))
		inst, _, err := config.Load(name)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		subnet := inst.Subnet
		undefineNetwork(t, inst.Bridge)

		mustOK(t, "other user's create on the freed subnet",
			other.createEmulated(t, otherName, tmpl, "subnet: "+subnet+"\n"))
		otherBridge := config.GenerateBridgeName(other.uid, otherName)
		otherBefore := networkXML(otherBridge)
		if !strings.Contains(otherBefore, inst.Gateway) {
			t.Fatalf("other user's network %s is not on %s, so there is no conflict to test:\n%s", otherBridge, subnet, otherBefore)
		}

		r := mustOK(t, "runner's start", env.runWithTimeout(longTimeout, "start", "--no-wait", name))
		if !strings.Contains(r.Stdout, "was claimed concurrently; re-allocating") {
			t.Errorf("start did not report the conflict, so the re-allocation path did not run:\n%s", r.Stdout)
		}
		moved, _, err := config.Load(name)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if moved.Subnet == subnet {
			t.Errorf("runner's instance is still recorded on %s, which the other user holds", subnet)
		}
		if x := networkXML(moved.Bridge); !strings.Contains(x, moved.Gateway) {
			t.Errorf("runner's network %s is not defined on its new subnet %s:\n%s", moved.Bridge, moved.Subnet, x)
		}
		if after := networkXML(otherBridge); after != otherBefore {
			t.Errorf("other user's network changed:\nbefore:\n%s\nafter:\n%s", otherBefore, after)
		}
		dom, filter := domainAndFilter(name)
		assertHostSideHealthy(t, env, name, dom, filter)
	})

	t.Run("user-chosen", func(t *testing.T) {
		env := env.sub(t)
		const subnet, gateway = "10.10.213.0/24", "10.10.213.1"
		name, otherName := nestedName("scp"), nestedName("scq")
		diagnoseOnFailure(t, env, name)
		mustOK(t, "runner's create", createEmulated(t, env, name, tmpl, "subnet: "+subnet+"\n"))
		bridge := config.GenerateBridgeName(os.Getuid(), name)
		undefineNetwork(t, bridge)

		mustOK(t, "other user's create on the freed subnet",
			other.createEmulated(t, otherName, tmpl, "subnet: "+subnet+"\n"))
		otherBridge := config.GenerateBridgeName(other.uid, otherName)
		otherBefore := networkXML(otherBridge)
		if !strings.Contains(otherBefore, gateway) {
			t.Fatalf("other user's network %s is not on %s:\n%s", otherBridge, subnet, otherBefore)
		}

		r := env.runWithTimeout(longTimeout, "start", "--no-wait", name)
		if r.Success() {
			t.Fatalf("start succeeded on a user-chosen subnet another user holds:\n%s", r.Stdout)
		}
		if !strings.Contains(r.Stderr, "the subnet was chosen explicitly") {
			t.Errorf("start failed without the pinned-subnet guidance:\n%s", r.Stderr)
		}
		if x := networkXML(bridge); x != "" {
			t.Errorf("runner's conflicting network %s was left defined:\n%s", bridge, x)
		}
		dom, _ := domainAndFilter(name)
		if s := virshState(dom); s == "running" {
			t.Errorf("runner's domain %s is running despite the failed start", dom)
		}
		if after := networkXML(otherBridge); after != otherBefore {
			t.Errorf("other user's network changed:\nbefore:\n%s\nafter:\n%s", otherBefore, after)
		}
	})
}

// TestInGuestExportAfterRun checks that an instance which has been started can
// still be exported. While a VM runs, libvirt hands its disks to the QEMU
// user, and it does not hand read-only ones (the base image the disk is
// layered on) back afterwards. The default export reads that base to flatten
// the disk. The suite's other export test exports an instance that was never
// started, so it cannot see this.
func TestInGuestExportAfterRun(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	installRunnerBlankBase(t)
	name := nestedName("exp")
	diagnoseOnFailure(t, env, name)
	mustOK(t, "create", createEmulated(t, env, name, emulationTemplate(t, env), ""))
	mustOK(t, "start", env.runWithTimeout(longTimeout, "start", "--no-wait", name))
	env.mustRun("stop", "--force", name)

	archive := filepath.Join(t.TempDir(), name+".abox.tar.gz")
	if r := env.runWithTimeout(longTimeout, "export", name, archive); !r.Success() {
		owners, _ := exec.Command("sudo", "-n", "sh", "-c",
			fmt.Sprintf("id %d; ls -ln /var/lib/libvirt/images/abox/%d/base/", os.Getuid(), os.Getuid())).CombinedOutput()
		t.Fatalf("export after a start/stop cycle failed: %v\n%s\nbase image ownership:\n%s", r.Err, r.Stderr, owners)
	}
	env.mustRun("remove", "--force", name)
	if !importEmulated(t, env, archive) {
		return
	}
	mustOK(t, "start of the imported instance", env.runWithTimeout(longTimeout, "start", "--no-wait", name))
	dom, filter := domainAndFilter(name)
	assertHostSideHealthy(t, env, name, dom, filter)
}
