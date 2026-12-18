package cloudinit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runHostKeyRepair runs the repair script against a fake /etc/ssh in a temp
// dir, with ssh-keygen, systemctl, restorecon and sync stubbed to log their
// arguments. Only ssh.socket reports enabled, like Ubuntu 24.04+. It returns
// the ssh dir and the command log.
func runHostKeyRepair(t *testing.T, files map[string]string) (sshDir, log string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	root := t.TempDir()
	sshDir = filepath.Join(root, "ssh")
	bin := filepath.Join(root, "bin")
	logPath := filepath.Join(root, "log")
	for _, d := range []string{sshDir, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(sshDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stub := func(name, body string) {
		script := "#!/bin/sh\necho \"" + name + " $*\" >> " + logPath + "\n" + body
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("ssh-keygen", "")
	stub("restorecon", "")
	stub("sync", "")
	stub("systemctl", `[ "$1" = is-enabled ] && { [ "$3" = ssh.socket ]; exit $?; }; exit 0`)

	script := strings.Replace(sshHostKeyRepairScript, "ssh_dir=/etc/ssh", "ssh_dir="+sshDir, 1)
	if script == sshHostKeyRepairScript {
		t.Fatal("repair script no longer sets ssh_dir=/etc/ssh; update this test")
	}
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("repair script failed: %v\n%s", err, out)
	}
	b, err := os.ReadFile(logPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return sshDir, string(b)
}

func TestSSHHostKeyRepairLeavesHealthyKeys(t *testing.T) {
	sshDir, log := runHostKeyRepair(t, map[string]string{
		"ssh_host_ed25519_key":     "PRIVATE",
		"ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA",
	})
	if strings.Contains(log, "ssh-keygen") || strings.Contains(log, "restart") {
		t.Errorf("healthy keys must be left alone (no regeneration, no sshd restart); log:\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(sshDir, "ssh_host_ed25519_key")); err != nil {
		t.Errorf("healthy key was removed: %v", err)
	}
}

func TestSSHHostKeyRepairRegeneratesEmptyKeys(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
	}{
		{"empty private key", map[string]string{
			"ssh_host_ed25519_key": "", "ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA",
		}},
		{"empty public key", map[string]string{
			"ssh_host_ed25519_key": "PRIVATE", "ssh_host_ed25519_key.pub": "",
		}},
		{"missing public key", map[string]string{
			"ssh_host_ed25519_key": "PRIVATE",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sshDir, log := runHostKeyRepair(t, tt.files)
			for _, f := range []string{"ssh_host_ed25519_key", "ssh_host_ed25519_key.pub"} {
				if _, err := os.Stat(filepath.Join(sshDir, f)); !os.IsNotExist(err) {
					t.Errorf("%s should be removed before regeneration (err %v)", f, err)
				}
			}
			for _, want := range []string{
				"ssh-keygen -A",
				"restorecon",
				"sync",
				"systemctl reset-failed ssh.socket",
				"systemctl --no-block restart ssh.socket",
			} {
				if !strings.Contains(log, want) {
					t.Errorf("missing %q; log:\n%s", want, log)
				}
			}
			// Units that aren't enabled must not be started: on 24.04+ starting
			// ssh.service would fight ssh.socket for port 22.
			if strings.Contains(log, "restart ssh.service") || strings.Contains(log, "restart sshd.service") {
				t.Errorf("restarted a unit that is not enabled; log:\n%s", log)
			}
			// A blocking restart from bootcmd deadlocks boot (sshd is ordered
			// after cloud-init.service).
			for line := range strings.SplitSeq(log, "\n") {
				if strings.HasPrefix(line, "systemctl restart") {
					t.Errorf("blocking restart %q would hang boot", line)
				}
			}
		})
	}
}

func TestSSHHostKeyRepairFirstBootNoKeys(t *testing.T) {
	// Cloud images ship without host keys; cloud-init's ssh module generates
	// them later in the same boot. With no files, dash leaves the glob literal,
	// which the script must skip rather than "repair".
	_, log := runHostKeyRepair(t, nil)
	if log != "" {
		t.Errorf("first boot with no keys must be a no-op; log:\n%s", log)
	}
}

func TestSSHHostKeyRepairMixedKeys(t *testing.T) {
	sshDir, log := runHostKeyRepair(t, map[string]string{
		"ssh_host_ed25519_key":     "PRIVATE",
		"ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA",
		"ssh_host_rsa_key":         "",
		"ssh_host_rsa_key.pub":     "ssh-rsa AAAA",
	})
	if _, err := os.Stat(filepath.Join(sshDir, "ssh_host_ed25519_key")); err != nil {
		t.Errorf("healthy ed25519 key must survive repairing another type: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sshDir, "ssh_host_rsa_key")); !os.IsNotExist(err) {
		t.Errorf("empty rsa key should be removed (err %v)", err)
	}
	if !strings.Contains(log, "ssh-keygen -A") {
		t.Errorf("expected regeneration; log:\n%s", log)
	}
}
