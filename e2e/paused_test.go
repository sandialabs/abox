//go:build e2e

package e2e

import (
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
)

// virshDomain runs a virsh subcommand against the instance's libvirt domain.
func virshDomain(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	b, err := backend.Get("libvirt")
	if err != nil {
		t.Fatalf("libvirt backend: %v", err)
	}
	dom := b.ResourceNames(name).VM
	full := append([]string{"-c", "qemu:///system", args[0], dom}, args[1:]...)
	out, err := exec.Command("virsh", full...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// TestPausedVM covers the paused-VM lifecycle end to end (libvirt only: it
// pauses the domain behind abox's back with `virsh suspend`, the same state a
// host I/O error such as a full disk produces):
//   - disk-touching commands refuse while the VM is paused;
//   - `abox start` restores a filter daemon that died during the pause and
//     resumes the guest with egress still enforced (host-side default-deny and
//     direct-egress block intact, sanctioned DNS/HTTP path working);
//   - doctor is healthy afterwards.
func TestPausedVM(t *testing.T) {
	skipIfBackendUnavailable(t)
	skipIfNoConfiguredBaseImage(t)
	skipInShortMode(t)
	if backendUnderTest() != "libvirt" {
		t.Skip("paused-VM e2e drives virsh directly; libvirt only")
	}

	env := newTestEnv(t)
	inst := env.newTestInstance()
	inst.create()
	inst.start()
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("SSH did not become available")
	}
	inst.waitForCloudInit()
	inst.allowlistAdd("example.com")
	inst.setFilterMode("active")

	if out, err := virshDomain(t, inst.name, "suspend"); err != nil {
		t.Fatalf("virsh suspend: %v\n%s", err, out)
	}
	if state, _ := virshDomain(t, inst.name, "domstate"); state != "paused" {
		t.Fatalf("domstate after suspend = %q, want paused", state)
	}

	t.Run("disk-commands-refuse-while-paused", func(t *testing.T) {
		env := env.sub(t)
		if r := env.run("export", inst.name, filepath.Join(t.TempDir(), "paused.tar.gz")); r.Success() {
			t.Error("export succeeded on a paused VM; it must refuse while QEMU holds the disk")
		} else if !strings.Contains(r.Stderr+r.Stdout, "paused") {
			t.Errorf("export refusal should say the VM is paused: %s", r.Stderr)
		}
		skipIfNoSnapshotSupport(t)
		if r := env.run("snapshot", "add", inst.name, "while-paused"); r.Success() {
			t.Error("snapshot add succeeded on a paused VM; it must refuse")
		}
	})

	// Kill the DNS filter while the guest is paused: start must bring it back
	// as part of the resume.
	_, paths, err := config.Load(inst.name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	dnsPID := readPID(t, paths.DNSPIDFile)
	if err := syscall.Kill(dnsPID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill dnsfilter %d: %v", dnsPID, err)
	}
	waitForDead(t, dnsPID)

	env.mustRunWithTimeout(longTimeout, "start", inst.name)

	if state, _ := virshDomain(t, inst.name, "domstate"); state != "running" {
		t.Fatalf("domstate after abox start = %q, want running", state)
	}
	if newPID := readPID(t, paths.DNSPIDFile); newPID == dnsPID {
		t.Errorf("dnsfilter PID unchanged (%d) after resume; the dead daemon was not restored", newPID)
	}
	if !inst.waitForSSH(60 * time.Second) {
		t.Fatal("SSH did not come back after resume")
	}

	t.Run("egress-enforced-after-resume", func(t *testing.T) {
		inst := inst.sub(t)

		// Direct egress must still be blocked (nwfilter).
		if r := inst.guestCanConnect("1.1.1.1", 443); r.Success() {
			t.Error("direct TCP to 1.1.1.1:443 succeeded after resume; egress is not enforced")
		}

		// Host-side guest→host default-deny must still be installed: a real
		// listener on a non-filter gateway port must be unreachable.
		gateway, _, httpPort := inst.gatewayAndPorts()
		l, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
		if err != nil {
			t.Fatalf("listen on gateway %s: %v", gateway, err)
		}
		defer l.Close()
		if r := inst.guestCanConnect(gateway, l.Addr().(*net.TCPAddr).Port); r.Success() {
			t.Error("guest reached a non-filter host port after resume; host firewall rules were lost")
		}

		// Sanctioned path still works (fail-closed guard): DNS via the
		// restored filter and HTTP via the proxy.
		res := inst.waitForSSHCondition(20*time.Second, 2*time.Second, func(r *runResult) bool {
			return r.Success()
		}, "getent", "ahosts", "example.com")
		if !res.Success() {
			t.Errorf("allowlisted domain should resolve through the restored dnsfilter: %s", res.Stderr)
		}
		if r := inst.waitForSSHCondition(20*time.Second, 2*time.Second, func(r *runResult) bool {
			return r.Success()
		}, tcpConnectCmd(gateway, httpPort)); !r.Success() {
			t.Errorf("httpfilter port should be reachable after resume: %s", r.Stderr)
		}
	})

	t.Run("doctor-healthy-after-resume", func(t *testing.T) {
		env := env.sub(t)
		if r := env.runWithTimeout(3*time.Minute, "doctor", "--plain", inst.name); !r.Success() {
			t.Errorf("doctor exited %d after resume, want 0\n%s", r.ExitCode, r.Stdout)
		}
	})
}
