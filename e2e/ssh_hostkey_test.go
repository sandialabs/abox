//go:build e2e

package e2e

import (
	"os"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
)

// TestSSHHostKeyRepairedAfterHardStop reproduces the failure behind the old
// TestConfigEditSubnet flake: a hard power-off soon after first boot left the
// guest's SSH host key files empty on disk, and since cloud-init never
// regenerates existing keys, sshd exited with "no hostkeys available" on every
// later boot. The bootcmd repair (internal/cloudinit SSHHostKeyRepairContributor)
// must regenerate them on the next start.
func TestSSHHostKeyRepairedAfterHardStop(t *testing.T) {
	skipIfBackendUnavailable(t)
	skipIfNoConfiguredBaseImage(t)
	skipInShortMode(t)

	env := newTestEnv(t)
	inst := env.newTestInstance()
	inst.create()
	inst.start()
	if !inst.waitForRunning(60 * time.Second) {
		t.Fatal("Instance did not start")
	}
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("SSH did not become available")
	}
	// Let first boot finish (and flush a grown XFS root) before the hard stop;
	// see RootFSWritebackContributor for the residual window this avoids.
	inst.waitForCloudInit()

	// Simulate the lost writeback: empty every host key and make that durable,
	// then hard-stop so nothing in the guest gets a chance to repair it.
	if r := inst.ssh("sudo sh -c 'for k in /etc/ssh/ssh_host_*_key; do : > \"$k\"; done; sync'"); !r.Success() {
		t.Fatalf("emptying guest host keys failed: %s%s", r.Stdout, r.Stderr)
	}
	inst.forceStop()

	// The repaired guest presents a new host key, so the pin from the first
	// connection no longer matches. Clearing it is the documented recovery
	// step (docs/troubleshooting.md); the case the old flake hit never
	// connected before the stop and needs no such step.
	paths, err := config.GetPaths(inst.name)
	if err != nil {
		t.Fatalf("config.GetPaths: %v", err)
	}
	if err := os.Remove(paths.KnownHosts); err != nil && !os.IsNotExist(err) {
		t.Fatalf("clearing known_hosts: %v", err)
	}

	inst.start()
	if !inst.waitForRunning(60 * time.Second) {
		t.Fatal("Instance did not restart")
	}
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("SSH did not come back after the host keys were emptied; the bootcmd repair did not run or did not restart sshd")
	}
	if r := inst.ssh("test -s /etc/ssh/ssh_host_ed25519_key"); !r.Success() {
		t.Error("guest ed25519 host key is still empty after the repair")
	}
}
