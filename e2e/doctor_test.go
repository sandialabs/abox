//go:build e2e

package e2e

import (
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/pkg/cmd/doctor"
)

// TestDoctorExitCodes exercises doctor's exit-code contract against a real VM:
// a healthy instance and a cleanly stopped one exit 0 (stopped is advisory), a
// broken filter daemon exits non-zero and is reported as the failure, and
// doctor recovers to 0 once `abox start` self-heals the instance.
func TestDoctorExitCodes(t *testing.T) {
	skipIfBackendUnavailable(t)
	skipIfNoConfiguredBaseImage(t)
	skipInShortMode(t)

	env := newTestEnv(t)
	inst := env.newTestInstance()
	inst.create()
	inst.start()
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("instance did not become reachable over SSH")
	}
	inst.waitForCloudInit()

	runDoctor := func() *runResult {
		t.Helper()
		return env.runWithTimeout(3*time.Minute, "doctor", "--plain", inst.name)
	}
	mustPass := func(state string) {
		t.Helper()
		if r := runDoctor(); !r.Success() {
			t.Fatalf("%s: doctor exited %d, want 0\nstdout:\n%s\nstderr:\n%s", state, r.ExitCode, r.Stdout, r.Stderr)
		}
	}

	mustPass("healthy running instance")

	inst.stop()
	mustPass("cleanly stopped instance")

	// Weird state: SIGKILL the HTTP filter so it cannot clean up, the same
	// crash TestFilterCrashRecovery recovers from.
	inst.start()
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("instance did not become reachable over SSH after restart")
	}
	_, paths, err := config.Load(inst.name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	pid := readPID(t, paths.HTTPPIDFile)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("failed to kill httpfilter pid=%d: %v", pid, err)
	}
	waitForDead(t, pid)

	r := runDoctor()
	if r.Success() {
		t.Fatalf("doctor exited 0 with the HTTP filter killed\nstdout:\n%s", r.Stdout)
	}
	if !strings.Contains(r.Stdout, "✗ "+doctor.CheckNameHTTPFilter) {
		t.Errorf("doctor did not report %q as failed\nstdout:\n%s", doctor.CheckNameHTTPFilter, r.Stdout)
	}

	if r := env.run("start", inst.name); !r.Success() {
		t.Fatalf("abox start after the filter crash failed: %v\nstdout: %s\nstderr: %s", r.Err, r.Stdout, r.Stderr)
	}
	mustPass("after abox start self-healed the filter")
}
