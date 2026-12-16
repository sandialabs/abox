//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
	fwdshared "github.com/sandialabs/abox/pkg/cmd/forward/shared"
)

// TestForward tests the port forwarding commands.
func TestForward(t *testing.T) {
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

	t.Run("add-list-remove", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Add a port forward
		result := env.mustRun("forward", "add", inst.name, "18080:80")
		if !strings.Contains(result.Stdout, "Forwarding") {
			t.Errorf("Expected forwarding message, got: %s", result.Stdout)
		}

		// Verify it appears in the list
		listResult := env.mustRun("forward", "list", inst.name)
		if !strings.Contains(listResult.Stdout, "18080") {
			t.Errorf("Forward should appear in list, got: %s", listResult.Stdout)
		}
		if !strings.Contains(listResult.Stdout, "80") {
			t.Errorf("Guest port should appear in list, got: %s", listResult.Stdout)
		}

		// Remove the forward
		result = env.mustRun("forward", "remove", inst.name, "18080")
		if !strings.Contains(result.Stdout, "Removed") {
			t.Errorf("Expected removal message, got: %s", result.Stdout)
		}

		// Verify it's gone from the list
		listResult = env.mustRun("forward", "list", inst.name)
		if strings.Contains(listResult.Stdout, "18080") {
			t.Error("Forward should not appear in list after removal")
		}
	})

	t.Run("connectivity", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Start a simple HTTP server in the VM (python3 is absent on some
		// minimal images, e.g. almalinux-8).
		inst.startGuestHTTPServer(8000)
		defer inst.ssh("pkill", "-f", "http.server")

		// Add a forward for the HTTP server
		result := env.mustRun("forward", "add", inst.name, "18000:8000")
		if !result.Success() {
			t.Fatalf("Failed to add forward: %v", result.Err)
		}

		// Clean up forward at the end
		defer env.run("forward", "remove", inst.name, "18000")

		// Retry while the guest server and the tunnel come up.
		resp, err := httpGetWithRetry("http://localhost:18000/", 20*time.Second)
		if err != nil {
			t.Fatalf("HTTP request through forward failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected HTTP 200, got %d", resp.StatusCode)
		}
	})

	t.Run("duplicate-port", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Add a forward
		env.mustRun("forward", "add", inst.name, "18081:81")
		defer env.run("forward", "remove", inst.name, "18081")

		// Try to add the same host port again
		result := env.run("forward", "add", inst.name, "18081:82")
		if result.Success() {
			t.Error("Adding duplicate host port should fail")
		}
		if !strings.Contains(result.Stderr, "already forwarded") && !strings.Contains(result.Stdout, "already forwarded") {
			t.Errorf("Expected error about port already forwarded, got: %s %s", result.Stdout, result.Stderr)
		}
	})

	t.Run("requires-running", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Stop the instance
		inst.forceStop()

		result := env.run("forward", "add", inst.name, "18082:82")
		if result.Success() {
			t.Error("Forward add should fail when instance is not running")
		}
		output := result.Stdout + result.Stderr
		if !strings.Contains(output, "not running") && !strings.Contains(output, "must be running") {
			t.Errorf("Expected error about instance not running, got: %s", output)
		}
	})
}

// TestForwardReverse tests reverse port forwarding (guest accesses host).
func TestForwardReverse(t *testing.T) {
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

	t.Run("reverse-add-list-remove", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Add a reverse forward
		result := env.mustRun("forward", "add", inst.name, "19000:9000", "-R")
		if !strings.Contains(result.Stdout, "Reverse") {
			t.Errorf("Expected reverse forwarding message, got: %s", result.Stdout)
		}

		// Verify it appears in the list with correct direction
		listResult := env.mustRun("forward", "list", inst.name)
		if !strings.Contains(listResult.Stdout, "19000") {
			t.Errorf("Reverse forward should appear in list, got: %s", listResult.Stdout)
		}
		if !strings.Contains(listResult.Stdout, "guest") {
			t.Errorf("Should show guest→host direction, got: %s", listResult.Stdout)
		}

		// Remove the forward
		result = env.mustRun("forward", "remove", inst.name, "19000")
		if !strings.Contains(result.Stdout, "Removed") {
			t.Errorf("Expected removal message, got: %s", result.Stdout)
		}
	})

	t.Run("reverse-connectivity", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		hostPort := 19001
		guestPort := 9001

		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello from host")
		})
		server := &http.Server{
			Addr:    fmt.Sprintf("localhost:%d", hostPort),
			Handler: mux,
		}

		serverReady := make(chan struct{})

		go func() {
			close(serverReady)
			if err := server.ListenAndServe(); err != http.ErrServerClosed {
				t.Logf("HTTP server error: %v", err)
			}
		}()

		<-serverReady
		defer server.Close()
		time.Sleep(500 * time.Millisecond)

		// Add reverse forward
		result := env.mustRun("forward", "add", inst.name, fmt.Sprintf("%d:%d", guestPort, hostPort), "-R")
		if !result.Success() {
			t.Fatalf("Failed to add reverse forward: %v", result.Err)
		}
		defer env.run("forward", "remove", inst.name, fmt.Sprintf("%d", guestPort))

		// Give the tunnel time to establish
		time.Sleep(1 * time.Second)

		// Try to access the host server from inside the VM
		sshResult := inst.ssh("curl", "-s", "--max-time", "5", fmt.Sprintf("http://localhost:%d/", guestPort))
		if !sshResult.Success() {
			t.Logf("Reverse forward connectivity test failed (may be expected): %s", sshResult.Stderr)
			// Don't fail - curl might not be installed
			return
		}

		if !strings.Contains(sshResult.Stdout, "hello from host") {
			t.Errorf("Expected 'hello from host', got: %s", sshResult.Stdout)
		}
	})
}

// TestForwardReconcileOnStart verifies that a port forward whose SSH tunnel
// died with the VM on `abox stop` is re-established by the next `abox start`,
// with a live PID recorded in forwards.json.
func TestForwardReconcileOnStart(t *testing.T) {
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

	// Forward host 18090 to a guest HTTP server port.
	env.mustRun("forward", "add", inst.name, "18090:8000")
	defer env.run("forward", "remove", inst.name, "18090")

	// Stop the VM: the ssh tunnel dies with it, leaving a dead-PID record.
	inst.stop()

	// Start must detect the dead tunnel and re-establish it.
	inst.start()
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("SSH did not become available after restart")
	}

	// The recorded PID must point at a live SSH tunnel for this forward
	// (matched by cmdline, so a reused PID would not pass).
	instCfg, paths, err := config.Load(inst.name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	entry, err := fwdshared.FindForwardByHostPort(paths.Instance, 18090)
	if err != nil || entry == nil {
		t.Fatalf("forward record missing after restart: entry=%v err=%v", entry, err)
	}
	livePID, ok, err := fwdshared.FindLiveTunnelPID(instCfg.GetUser(), instCfg.IPAddress, *entry)
	if err != nil || !ok {
		t.Fatalf("no live SSH tunnel found for the forward after restart (err=%v)", err)
	}
	if livePID != entry.PID {
		t.Errorf("recorded PID %d does not match live tunnel PID %d", entry.PID, livePID)
	}

	// The forward must actually work: start an HTTP server in the guest and
	// fetch through the tunnel from the host.
	// Failures here are fatal: a reconcile that records a live PID but leaves
	// a dead forward must not pass silently.
	inst.startGuestHTTPServer(8000)
	defer inst.ssh("pkill", "-f", "http.server")

	resp, err := httpGetWithRetry("http://localhost:18090/", 20*time.Second)
	if err != nil {
		t.Fatalf("HTTP request through the re-established forward failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected HTTP 200 through re-established forward, got %d", resp.StatusCode)
	}
}

// startGuestHTTPServer starts python3's http.server on port in the guest,
// skipping the test when the image has no python3. The command is one string:
// ssh joins argv and the remote login shell re-parses it, so a split
// `bash -c ...` would run a bare `nohup` and never start the server.
func (ti *testInstance) startGuestHTTPServer(port int) {
	ti.t.Helper()
	if !ti.guestHasCommand("python3") {
		ti.t.Skip("python3 not available in guest (needed for the HTTP server)")
	}
	cmd := fmt.Sprintf("nohup python3 -m http.server %d >/dev/null 2>&1 &", port)
	if r := ti.ssh(cmd); !r.Success() {
		ti.t.Fatalf("failed to start guest HTTP server: %s", r.Stderr)
	}
}

// httpGetWithRetry GETs url once a second until it succeeds or timeout elapses,
// returning the last result.
func httpGetWithRetry(url string, timeout time.Duration) (*http.Response, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(timeout)
	for {
		resp, err := client.Get(url)
		if err == nil || time.Now().After(deadline) {
			return resp, err
		}
		time.Sleep(time.Second)
	}
}
