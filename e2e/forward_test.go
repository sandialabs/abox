//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
	fwdshared "github.com/sandialabs/abox/pkg/cmd/forward/shared"
)

// testForward tests the port forwarding commands.
func testForward(t *testing.T, inst *testInstance) {
	env := inst.env

	t.Run("add-list-remove", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		port := strconv.Itoa(freeHostPort(t))
		// Add a port forward
		result := env.mustRun("forward", "add", inst.name, port+":80")
		if !strings.Contains(result.Stdout, "Forwarding") {
			t.Errorf("Expected forwarding message, got: %s", result.Stdout)
		}

		// Verify it appears in the list
		listResult := env.mustRun("forward", "list", inst.name)
		if !strings.Contains(listResult.Stdout, port) {
			t.Errorf("Forward should appear in list, got: %s", listResult.Stdout)
		}
		if !strings.Contains(listResult.Stdout, "80") {
			t.Errorf("Guest port should appear in list, got: %s", listResult.Stdout)
		}

		// Remove the forward
		result = env.mustRun("forward", "remove", inst.name, port)
		if !strings.Contains(result.Stdout, "Removed") {
			t.Errorf("Expected removal message, got: %s", result.Stdout)
		}

		// Verify it's gone from the list
		listResult = env.mustRun("forward", "list", inst.name)
		if strings.Contains(listResult.Stdout, port) {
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
		port := strconv.Itoa(freeHostPort(t))
		result := env.mustRun("forward", "add", inst.name, port+":8000")
		if !result.Success() {
			t.Fatalf("Failed to add forward: %v", result.Err)
		}

		// Clean up forward at the end
		defer env.run("forward", "remove", inst.name, port)

		// Retry while the guest server and the tunnel come up.
		resp, err := httpGetWithRetry("http://localhost:"+port+"/", 20*time.Second)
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
		port := strconv.Itoa(freeHostPort(t))
		env.mustRun("forward", "add", inst.name, port+":81")
		defer env.run("forward", "remove", inst.name, port)

		// Try to add the same host port again
		result := env.run("forward", "add", inst.name, port+":82")
		if result.Success() {
			t.Error("Adding duplicate host port should fail")
		}
		if !strings.Contains(result.Stderr, "already forwarded") && !strings.Contains(result.Stdout, "already forwarded") {
			t.Errorf("Expected error about port already forwarded, got: %s %s", result.Stdout, result.Stderr)
		}
	})
}

// testForwardReverse tests reverse port forwarding (guest accesses host).
func testForwardReverse(t *testing.T, inst *testInstance) {
	env := inst.env

	// A reverse spec is still <host-port>:<guest-port>: the guest listens on
	// the second and reaches the host's first.
	t.Run("reverse-add-list-remove", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		port := strconv.Itoa(freeHostPort(t))
		result := env.mustRun("forward", "add", inst.name, port+":9000", "-R")
		if !strings.Contains(result.Stdout, "Reverse") {
			t.Errorf("Expected reverse forwarding message, got: %s", result.Stdout)
		}

		// Verify it appears in the list with correct direction
		listResult := env.mustRun("forward", "list", inst.name)
		if !strings.Contains(listResult.Stdout, port) {
			t.Errorf("Reverse forward should appear in list, got: %s", listResult.Stdout)
		}
		if !strings.Contains(listResult.Stdout, "guest") {
			t.Errorf("Should show guest→host direction, got: %s", listResult.Stdout)
		}

		result = env.mustRun("forward", "remove", inst.name, port)
		if !strings.Contains(result.Stdout, "Removed") {
			t.Errorf("Expected removal message, got: %s", result.Stdout)
		}
	})

	t.Run("reverse-connectivity", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		const guestPort = 9001

		// Listening before the forward exists, on a port the kernel picked.
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen on the host: %v", err)
		}
		hostPort := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, "hello from host")
		})}
		go func() {
			if err := server.Serve(l); err != http.ErrServerClosed {
				t.Logf("HTTP server error: %v", err)
			}
		}()
		defer server.Close()

		env.mustRun("forward", "add", inst.name, fmt.Sprintf("%s:%d", hostPort, guestPort), "-R")
		defer env.run("forward", "remove", inst.name, hostPort)

		// Retry while the tunnel comes up. --noproxy: the guest's proxy
		// settings must not send a request for its own loopback to the filter.
		got := inst.waitForSSHCondition(20*time.Second, 2*time.Second, func(r *runResult) bool {
			return r.Success() && strings.Contains(r.Stdout, "hello from host")
		}, "curl", "-s", "--noproxy", "localhost", "--max-time", "5", fmt.Sprintf("http://localhost:%d/", guestPort))
		if !strings.Contains(got.Stdout, "hello from host") {
			t.Errorf("the guest did not reach the host's server through the reverse forward: %v\n%s%s", got.Err, got.Stdout, got.Stderr)
		}
	})
}

// TestForwardReconcileOnStart verifies that a port forward whose SSH tunnel
// died with the VM on `abox stop` is re-established by the next `abox start`,
// with a live PID recorded in forwards.json.
func TestForwardReconcileOnStart(t *testing.T) {
	requireVMHost(t)
	env, inst := bootInstance(t)

	// Forward a host port to a guest HTTP server port.
	hostPort := freeHostPort(t)
	port := strconv.Itoa(hostPort)
	env.mustRun("forward", "add", inst.name, port+":8000")
	defer env.run("forward", "remove", inst.name, port)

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
	entry, err := fwdshared.FindForwardByHostPort(paths.Instance, hostPort)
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

	resp, err := httpGetWithRetry("http://localhost:"+port+"/", 20*time.Second)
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
