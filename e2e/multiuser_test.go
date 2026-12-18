//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/pkg/cmd/factory"
)

// EnvSecondUser names a second local account used by the multi-user e2e test.
// See e2e/README.md ("Multi-user e2e") for the required host setup.
const EnvSecondUser = "ABOX_E2E_SECOND_USER"

// otherUser drives abox as a second local account through `sudo -n -u`, with
// its own privilege helper bound to that account's uid.
type otherUser struct {
	t      *testing.T
	name   string
	uid    int
	home   string
	binary string // world-executable copy of the abox binary
	socket string
	token  string
}

// setupOtherUser resolves EnvSecondUser, copies the abox binary somewhere that
// user can execute, and starts a privilege helper for its uid. Skips (never
// fails) when the host is not prepared for multi-user testing.
func setupOtherUser(t *testing.T, env *testEnv) *otherUser {
	t.Helper()
	name := os.Getenv(EnvSecondUser)
	if name == "" {
		t.Skipf("%s not set; see e2e/README.md for multi-user e2e setup", EnvSecondUser)
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Skipf("second user %q: %v", name, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	if uid == os.Getuid() {
		t.Fatalf("%s must name a different account than the one running the tests", EnvSecondUser)
	}
	if out, err := exec.Command("sudo", "-n", "-u", name, "true").CombinedOutput(); err != nil {
		t.Skipf("passwordless `sudo -u %s` unavailable: %v %s", name, err, out)
	}

	// The test binary usually lives under the runner's home, which the other
	// account cannot traverse; give it its own world-executable copy.
	dir, err := os.MkdirTemp("", "abox-e2e-mu-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	bin := filepath.Join(dir, "abox")
	if err := copyExecutable(env.aboxBinary, bin); err != nil {
		t.Fatalf("copy abox binary: %v", err)
	}

	// abox only trusts an external helper socket inside the caller's own
	// secure runtime dir (/run/user/<uid>), which needs a logind session or
	// lingering for the second account.
	runtimeDir := "/run/user/" + strconv.Itoa(uid)
	if exec.Command("sudo", "-n", "-u", name, "test", "-d", runtimeDir, "-a", "-O", runtimeDir).Run() != nil {
		t.Skipf("%s has no runtime dir %s; run `sudo loginctl enable-linger %s`", name, runtimeDir, name)
	}

	o := &otherUser{t: t, name: name, uid: uid, home: u.HomeDir, binary: bin}
	o.startHelper(filepath.Join(runtimeDir, fmt.Sprintf("abox-e2e-mu-%d.sock", os.Getpid())))
	return o
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// startHelper runs a dedicated privilege helper whose --allowed-uid is the
// other account, mirroring startSharedHelper for the runner's uid.
func (o *otherUser) startHelper(socket string) {
	o.t.Helper()
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		o.t.Fatalf("token: %v", err)
	}
	o.token = hex.EncodeToString(tok)
	o.socket = socket

	cmd := exec.Command("sudo", "-n", o.binary, "privilege-helper",
		"--socket", o.socket, "--allowed-uid", strconv.Itoa(o.uid))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		o.t.Fatalf("stdin pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		o.t.Skipf("cannot start a privilege helper for %s via sudo -n: %v", o.name, err)
	}
	_, _ = io.WriteString(stdin, o.token+"\n")
	_ = stdin.Close()
	o.t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	// The socket is inside the other account's 0700 runtime dir, which the
	// runner cannot stat; poll as that account.
	deadline := time.Now().Add(30 * time.Second)
	for exec.Command("sudo", "-n", "-u", o.name, "test", "-S", o.socket).Run() != nil {
		if time.Now().After(deadline) {
			o.t.Fatalf("second user's helper socket %s did not appear", o.socket)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// run executes abox as the other account with that account's HOME (and so
// its own XDG data/runtime dirs) and helper.
func (o *otherUser) run(timeout time.Duration, args ...string) *runResult {
	o.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	envArgs := []string{
		"-n", "-u", o.name, "env", "-i",
		"HOME=" + o.home,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(o.uid),
		factory.EnvPrivilegeSocket + "=" + o.socket,
		factory.EnvPrivilegeToken + "=" + o.token,
	}
	if b := os.Getenv(factory.EnvBackend); b != "" {
		envArgs = append(envArgs, factory.EnvBackend+"="+b)
	}
	envArgs = append(envArgs, o.binary)
	envArgs = append(envArgs, args...)
	cmd := exec.CommandContext(ctx, "sudo", envArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	o.t.Logf("Running as %s: abox %s", o.name, strings.Join(args, " "))
	err := cmd.Run()
	r := &runResult{Stdout: stdout.String(), Stderr: stderr.String(), Err: err}
	if ee, ok := err.(*exec.ExitError); ok {
		r.ExitCode = ee.ExitCode()
	} else if err != nil {
		r.ExitCode = -1
	}
	if r.Stderr != "" {
		o.t.Logf("stderr (%s):\n%s", o.name, r.Stderr)
	}
	return r
}

func (o *otherUser) mustRun(timeout time.Duration, args ...string) *runResult {
	o.t.Helper()
	r := o.run(timeout, args...)
	if !r.Success() {
		o.t.Fatalf("abox %s as %s failed: %v\nstdout: %s\nstderr: %s",
			strings.Join(args, " "), o.name, r.Err, r.Stdout, r.Stderr)
	}
	return r
}

// canRead reports whether the other account can read path.
func (o *otherUser) canRead(path string) bool {
	return exec.Command("sudo", "-n", "-u", o.name, "test", "-r", path).Run() == nil
}

func virshState(dom string) string {
	out, _ := exec.Command("virsh", "-c", "qemu:///system", "domstate", dom).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// TestMultiUser runs two local accounts with same-named instances on one
// libvirt host and checks that neither can observe or disturb the other:
// per-user domain/bridge names and subnets, private instance data and disks,
// and that the second user stopping/removing its instance leaves the first
// user's VM running with egress still enforced.
//
// Opt-in: set ABOX_E2E_SECOND_USER (see e2e/README.md).
func TestMultiUser(t *testing.T) {
	skipIfBackendUnavailable(t)
	skipIfNoConfiguredBaseImage(t)
	skipInShortMode(t)
	if backendUnderTest() != "libvirt" {
		t.Skip("multi-user e2e targets the libvirt backend")
	}

	env := newTestEnv(t)
	other := setupOtherUser(t, env)

	if r := other.run(defaultTimeout, "base", "list"); !r.Success() || !strings.Contains(r.Stdout, getBaseImage()) {
		t.Skipf("second user %s has no %s base image; run `sudo -u %s abox base pull %s`",
			other.name, getBaseImage(), other.name, getBaseImage())
	}

	name := fmt.Sprintf("%smu%d", testInstancePrefix, time.Now().UnixNano()%1000000)
	a := &testInstance{env: env, name: name, t: t}
	t.Cleanup(a.cleanup)
	diagnoseOnFailure(t, env, name)
	t.Cleanup(func() {
		other.run(defaultTimeout, "stop", "--force", name)
		other.run(defaultTimeout, "remove", "--force", name)
	})

	a.create()
	other.mustRun(longTimeout, "create", name, "--cpus", "1", "--memory", "512", "--base", getBaseImage())
	a.start()
	other.mustRun(longTimeout, "start", name)

	aDom, bDom := config.DomainNameFor(os.Getuid(), name), config.DomainNameFor(other.uid, name)
	aBridge, bBridge := config.GenerateBridgeName(os.Getuid(), name), config.GenerateBridgeName(other.uid, name)

	t.Run("distinct-resources", func(t *testing.T) {
		if aDom == bDom || aBridge == bBridge {
			t.Fatalf("per-user names collide: dom %s/%s bridge %s/%s", aDom, bDom, aBridge, bBridge)
		}
		for _, d := range []string{aDom, bDom} {
			if s := virshState(d); s != "running" {
				t.Errorf("domain %s state = %q, want running", d, s)
			}
		}
		aInst, _, err := config.Load(name)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if aInst.Bridge != aBridge {
			t.Errorf("runner's bridge = %s, want per-user %s", aInst.Bridge, aBridge)
		}
		bStatus := other.mustRun(defaultTimeout, "status", name).Stdout
		if strings.Contains(bStatus, aInst.Subnet) {
			t.Errorf("second user's instance reports the runner's subnet %s:\n%s", aInst.Subnet, bStatus)
		}
	})

	t.Run("private-data", func(t *testing.T) {
		_, aPaths, err := config.Load(name)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		for _, p := range []string{aPaths.SSHKey, aPaths.CAKey, aPaths.Config, aPaths.Disk, aPaths.DNSSocket} {
			if other.canRead(p) {
				t.Errorf("second user can read the runner's %s", p)
			}
		}
	})

	if !a.waitForSSH(120 * time.Second) {
		t.Fatal("runner's instance never became reachable over SSH")
	}
	a.waitForCloudInit()
	a.allowlistAdd("example.com")
	a.setFilterMode("active")

	// The second user tears its same-named instance down completely.
	other.mustRun(defaultTimeout, "stop", "--force", name)
	other.mustRun(defaultTimeout, "remove", "--force", name)

	t.Run("runner-unaffected-by-other-teardown", func(t *testing.T) {
		a := a.sub(t)
		if s := virshState(aDom); s != "running" {
			t.Fatalf("runner's domain %s is %q after the other user removed theirs", aDom, s)
		}
		if r := a.guestCanConnect("1.1.1.1", 443); r.Success() {
			t.Error("runner's guest gained direct egress after the other user's teardown")
		}
		gateway, _, _ := a.gatewayAndPorts()
		l, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
		if err != nil {
			t.Fatalf("listen on gateway: %v", err)
		}
		defer l.Close()
		if r := a.guestCanConnect(gateway, l.Addr().(*net.TCPAddr).Port); r.Success() {
			t.Error("runner's host-side default-deny was flushed by the other user's teardown")
		}
		if r := a.waitForSSHCondition(20*time.Second, 2*time.Second, func(r *runResult) bool {
			return r.Success()
		}, "getent", "ahosts", "example.com"); !r.Success() {
			t.Errorf("runner's DNS filter path broke after the other user's teardown: %s", r.Stderr)
		}
	})
}
