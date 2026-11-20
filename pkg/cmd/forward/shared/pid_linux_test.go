//go:build linux

package shared

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestFindTunnelPID_ExactArgv exercises the /proc scan against a real process
// whose argv looks like an abox tunnel: argv[0] named ssh, "-L <spec>" and the
// user@ip target as separate elements. The mirrored reverse entry (same spec,
// -R) and a different target must not match.
func TestFindTunnelPID_ExactArgv(t *testing.T) {
	const (
		user = "e2etestuser"
		ip   = "192.0.2.1"
	)
	entry := ForwardEntry{HostPort: 19999, GuestPort: 80}

	// A symlink named "ssh" to /bin/sh gives argv[0] a basename of ssh. The
	// compound command keeps sh from exec-optimizing itself away into bare
	// `sleep` (which would drop the extra argv from /proc/<pid>/cmdline); the
	// remaining args become $0.. and are ignored.
	fakeSSH := filepath.Join(t.TempDir(), "ssh")
	if err := os.Symlink("/bin/sh", fakeSSH); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	cmd := exec.Command(fakeSSH, "-c", "sleep 30; exit 0", "-L", ForwardArg(entry), "-N", "-f", user+"@"+ip)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start helper process: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// Poll (via WaitForTunnel, the production discovery path) until the child
	// has exec'd and its cmdline is visible.
	pid, err := WaitForTunnel(5*time.Second, user, ip, entry)
	if err != nil {
		t.Fatalf("expected to find helper process: %v", err)
	}
	if pid != cmd.Process.Pid {
		t.Errorf("found pid %d, want %d", pid, cmd.Process.Pid)
	}
	if !IsTunnelPID(pid, user, ip, entry) {
		t.Error("IsTunnelPID(helper) = false, want true")
	}
	if IsTunnelPID(pid, "other", "198.51.100.9", entry) {
		t.Error("IsTunnelPID(helper, wrong target) = true, want false")
	}

	mirrored := ForwardEntry{HostPort: 80, GuestPort: 19999, Reverse: true}
	if pid, err := FindTunnelPID(user, ip, mirrored); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("mirrored reverse entry: pid %d, err %v; want ErrNoTunnel", pid, err)
	}
	if IsTunnelPID(cmd.Process.Pid, user, ip, mirrored) {
		t.Error("IsTunnelPID(helper, mirrored) = true, want false")
	}
	if pid, err := FindTunnelPID("other", "198.51.100.9", entry); err == nil {
		t.Errorf("wrong target matched pid %d; want no match", pid)
	}
}

// TestStopTunnel_FallsBackToLiveTunnel covers a stale record: the recorded PID
// is not the tunnel, but a live tunnel exists under another PID. StopTunnel
// must find and terminate it rather than leave it listening.
func TestStopTunnel_FallsBackToLiveTunnel(t *testing.T) {
	const (
		user = "e2etestuser"
		ip   = "192.0.2.2"
	)
	entry := ForwardEntry{HostPort: 19998, GuestPort: 80, PID: os.Getpid()}

	fakeSSH := filepath.Join(t.TempDir(), "ssh")
	if err := os.Symlink("/bin/sh", fakeSSH); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	cmd := exec.Command(fakeSSH, "-c", "sleep 30; exit 0", "-L", ForwardArg(entry), "-N", "-f", user+"@"+ip)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start helper process: %v", err)
	}
	// Reap concurrently so the terminated child doesn't linger as a zombie
	// (which IsAlive would still report as alive).
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })

	if _, err := WaitForTunnel(5*time.Second, user, ip, entry); err != nil {
		t.Fatalf("expected to find helper process: %v", err)
	}
	if err := StopTunnel(user, ip, entry); err != nil {
		t.Fatalf("StopTunnel() error = %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("live tunnel was not terminated")
	}
	// The recorded PID (this test process) was not the tunnel and must have
	// been left alone — reaching this line proves it.
}
