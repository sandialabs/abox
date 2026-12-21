//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/pkg/cmd/factory"
)

// setuidHelperPath is where `make install-helper` puts the setuid helper.
const setuidHelperPath = "/usr/local/bin/abox-helper"

// installSetuidHelper installs ../abox-helper the way `make install-helper`
// does (root:abox, mode 4750, creating the abox group) and undoes exactly
// what it added when the test ends.
func installSetuidHelper(t *testing.T) {
	t.Helper()
	src, err := filepath.Abs("../abox-helper")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("no abox-helper binary next to abox (%v); run `make build-helper`", err)
	}
	if _, err := os.Lstat(setuidHelperPath); err == nil {
		t.Fatalf("%s already exists; this test installs and removes its own", setuidHelperPath)
	}
	if _, err := user.LookupGroup("abox"); err != nil {
		asRoot(t, "groupadd", "--system", "abox")
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "groupdel", "abox").Run() })
	}
	asRoot(t, "install", "-o", "root", "-g", "abox", "-m", "4750", src, setuidHelperPath)
	t.Cleanup(func() { _ = exec.Command("sudo", "-n", "rm", "-f", setuidHelperPath).Run() })
}

// TestInGuestSetuidHelper covers the setuid abox-helper, which every other
// e2e test bypasses by handing abox a sudo-started helper:
//
//   - an account in the abox group, with no sudo rights and no helper handed
//     to it, runs a whole instance lifecycle, so abox found the setuid
//     helper, the helper accepted the caller and its socket, and it did the
//     root-only work (storage root, firewall rules);
//   - an account outside the group gets nowhere and leaves nothing behind;
//   - the helper refuses socket paths that would turn its root-owned
//     chown/chmod/unlink against someone else's file, and refuses to run as
//     plain root.
func TestInGuestSetuidHelper(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	installSetuidHelper(t)
	member := newGuestUser(t, env, secondUser, inGroups("abox"), withoutHelper())
	outsider := newGuestUser(t, env, thirdUser, withoutHelper())
	tmpl := emulationTemplate(t, env)

	t.Run("group-member-lifecycle", func(t *testing.T) {
		if out, err := exec.Command("sudo", "-n", "-u", member.name, "sudo", "-n", "true").CombinedOutput(); err == nil {
			t.Fatalf("%s has sudo rights, so success below would not prove the setuid path: %s", member.name, out)
		}
		member.installBlankBase(t)
		name := nestedName("suh")
		bridge := config.GenerateBridgeName(member.uid, name)
		mustOK(t, "create", member.createEmulated(t, name, tmpl, ""))
		mustOK(t, "start", member.run(longTimeout, "start", "--no-wait", name))
		if s := virshState(config.DomainNameFor(member.uid, name)); s != "running" {
			t.Errorf("domain is %q after start, want running", s)
		}
		// Only root can have installed these.
		if rules := asRoot(t, "iptables-save"); !strings.Contains(rules, bridge) {
			t.Errorf("no iptables rule names the instance's bridge %s after start", bridge)
		}
		out := member.run(defaultTimeout, "doctor", name, "--plain").Stdout
		for _, check := range []string{"Egress filter defined", "Egress enforcement active"} {
			if line := doctorLine(out, check); !strings.HasPrefix(line, "✓") {
				t.Errorf("doctor check %q did not pass: %q\nfull output:\n%s", check, line, out)
			}
		}
		mustOK(t, "stop", member.run(defaultTimeout, "stop", "--force", name))
		mustOK(t, "remove", member.run(defaultTimeout, "remove", "--force", name))
		if rules := asRoot(t, "iptables-save"); strings.Contains(rules, bridge) {
			t.Errorf("iptables still names %s after remove", bridge)
		}
	})

	t.Run("non-member-refused", func(t *testing.T) {
		outsider.installBlankBase(t)
		name := nestedName("sun")
		r := outsider.createEmulated(t, name, tmpl, "")
		if r.Success() {
			// create may not need root if the storage root already exists;
			// start always does.
			r = outsider.run(longTimeout, "start", "--no-wait", name)
		}
		if r.Success() {
			t.Fatalf("an account outside the abox group, without sudo, got an instance started:\n%s", r.Stdout)
		}
		// It must have failed at privilege escalation, not for some unrelated
		// reason that would pass this subtest just the same.
		if !strings.Contains(r.Stderr, "privilege") {
			t.Errorf("the outsider failed for a reason unrelated to privilege:\n%s", r.Stderr)
		}
		if s := virshState(config.DomainNameFor(outsider.uid, name)); s == "running" {
			t.Errorf("the outsider's domain is running")
		}
		if rules := asRoot(t, "iptables-save"); strings.Contains(rules, config.GenerateBridgeName(outsider.uid, name)) {
			t.Errorf("iptables names the outsider's bridge")
		}
		// The binary itself is not executable outside the group (mode 4750).
		// Asked of the kernel with access(2), by the runner, which is outside it
		// too: running the helper would prove nothing, since it turns away
		// callers outside the abox group whatever its mode. That a member can
		// execute it, group-member-lifecycle already showed: with no sudo and no
		// helper handed to it, that account's whole lifecycle went through it.
		g, err := user.LookupGroup("abox")
		if err != nil {
			t.Fatal(err)
		}
		gid, _ := strconv.Atoi(g.Gid)
		requireNoAccessGroups(t, gid)
		wantDenied(t, "execute", setuidHelperPath, unix.Access(setuidHelperPath, unix.X_OK))
	})

	// runHelper runs the setuid helper directly as an account with a token on
	// stdin. A helper that accepts keeps serving, so a timeout means "accepted".
	runHelper := func(sudoArgs []string, socket string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		args := append(append([]string{"-n"}, sudoArgs...), setuidHelperPath, "--socket", socket)
		cmd := exec.CommandContext(ctx, "sudo", args...)
		cmd.Stdin = strings.NewReader(strings.Repeat("a", 64) + "\n")
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			return string(out), nil
		}
		return string(out), err
	}
	wantRefused := func(t *testing.T, out string, err error, want string) {
		t.Helper()
		if err == nil {
			t.Fatalf("helper accepted; want a refusal containing %q\n%s", want, out)
		}
		if !strings.Contains(out, want) {
			t.Errorf("helper refused for a different reason\n got: %s\nwant substring: %q", strings.TrimSpace(out), want)
		}
	}
	asMember := []string{"-u", member.name}
	runtimeDir := "/run/user/" + strconv.Itoa(member.uid)

	t.Run("socket-path/symlink-to-root-file", func(t *testing.T) {
		// A decoy standing in for any root-owned file the caller would like
		// chowned to itself.
		decoy := filepath.Join(t.TempDir(), "decoy")
		asRoot(t, "install", "-o", "root", "-g", "root", "-m", "0600", "/dev/null", decoy)
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "rm", "-f", decoy).Run() })
		link := filepath.Join(runtimeDir, "abox-e2e-link.sock")
		member.sudo(t, "ln", "-sfn", decoy, link)
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "-u", member.name, "rm", "-f", link).Run() })

		out, err := runHelper(asMember, link)
		wantRefused(t, out, err, "--socket:")
		if st := strings.TrimSpace(asRoot(t, "stat", "-c", "%U:%G %a %F", decoy)); st != "root:root 600 regular empty file" {
			t.Errorf("the root-owned file behind the symlink changed: %s", st)
		}
		if !member.can("-L", link) {
			t.Errorf("the helper removed or replaced the symlink at the socket path")
		}
	})

	t.Run("socket-path/regular-file", func(t *testing.T) {
		file := filepath.Join(runtimeDir, "abox-e2e-file.sock")
		member.sudo(t, "sh", "-c", "echo keep > "+file)
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "-u", member.name, "rm", "-f", file).Run() })
		out, err := runHelper(asMember, file)
		wantRefused(t, out, err, "--socket:")
		if !member.can("-f", file) {
			t.Errorf("the helper removed or replaced the regular file at the socket path")
		}
	})

	t.Run("socket-path/world-writable-parent", func(t *testing.T) {
		// /tmp is writable by everyone, so anyone could swap the entry.
		out, err := runHelper(asMember, fmt.Sprintf("/tmp/abox-e2e-%d.sock", time.Now().UnixNano()))
		wantRefused(t, out, err, "--socket:")
	})

	t.Run("socket-path/other-users-dir", func(t *testing.T) {
		out, err := runHelper(asMember, filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "abox-e2e-foreign.sock"))
		wantRefused(t, out, err, "--socket:")
	})

	t.Run("direct-root", func(t *testing.T) {
		out, err := runHelper(nil, "/run/abox-e2e-root.sock")
		wantRefused(t, out, err, "must not be run directly as root")
	})
}

// Environment of the TestHelperPeerProbe child process.
const (
	envPeerProbeSocket = "ABOX_E2E_PEER_PROBE_SOCKET"
	peerProbeAccepted  = "PEER-PROBE: accepted"
	peerProbeRejected  = "PEER-PROBE: rejected:"
	// The socket could not be connected to at all, so the filesystem, not
	// the helper's peer check, stopped it.
	peerProbeUnreachable = "PEER-PROBE: unreachable:"
)

// pingHelper sends the helper's unauthenticated Ping over socket.
func pingHelper(socket string) error {
	conn, err := rpc.UnixDial(socket)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = rpc.NewEgressClient(conn).Ping(ctx, &rpc.Empty{})
	return err
}

// TestHelperPeerProbe is not a test of its own: TestInGuestHelperPeerUID
// re-runs this test binary as other accounts to dial a helper socket from a
// different uid, which no in-process client can do.
func TestHelperPeerProbe(t *testing.T) {
	socket := os.Getenv(envPeerProbeSocket)
	if socket == "" {
		t.Skip("child process of TestInGuestHelperPeerUID")
	}
	// Connect first: Ping alone cannot tell a socket this account may not reach
	// from a helper that hung up on it, and only the latter tests the peer
	// check.
	c, err := net.Dial("unix", socket)
	if err != nil {
		fmt.Printf("%s %v\n", peerProbeUnreachable, err)
		return
	}
	_ = c.Close()
	if err := pingHelper(socket); err != nil {
		fmt.Printf("%s %v\n", peerProbeRejected, err)
		return
	}
	fmt.Println(peerProbeAccepted)
}

// TestInGuestHelperPeerUID checks that a privilege helper only talks to the
// uid it was started for. On Linux the helper's socket is world-connectable
// by design (the helper is root, its client is not), so when the socket is
// not hidden inside a 0700 directory the kernel-reported peer uid is the only
// thing between another local user and root's firewall. Ping needs no token,
// so a refusal here can only come from that check.
func TestInGuestHelperPeerUID(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	other := newGuestUser(t, env, secondUser, withoutHelper())

	// A directory everyone can traverse, unlike /run/user/<uid>.
	dir, err := os.MkdirTemp("", "abox-e2e-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("sudo", "-n", "rm", "-rf", dir).Run() })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "helper.sock")
	startSudoHelper(t, env.aboxBinary, socket, os.Getuid(), "")

	if err := pingHelper(socket); err != nil {
		t.Fatalf("the helper refused the uid it was started for: %v", err)
	}

	// The same client code, run as other uids.
	probe := probeBinary(t, dir)
	for _, c := range []struct {
		who  string
		sudo []string
	}{
		{"another user", []string{"-u", other.name}},
		{"root", nil},
	} {
		t.Run(strings.ReplaceAll(c.who, " ", "-"), func(t *testing.T) {
			// GO_TEST_SHORT keeps the child's TestMain from starting a helper.
			args := append(append([]string{"-n"}, c.sudo...), "env", "GO_TEST_SHORT=1",
				envPeerProbeSocket+"="+socket, probe, "-test.run", "^TestHelperPeerProbe$", "-test.v")
			out, err := exec.Command("sudo", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("probe as %s did not run: %v\n%s", c.who, err, out)
			}
			switch {
			case strings.Contains(string(out), peerProbeUnreachable):
				t.Fatalf("probe as %s could not connect to %s, so the peer check was not what stopped it:\n%s", c.who, socket, out)
			case strings.Contains(string(out), peerProbeAccepted):
				t.Errorf("a helper started for uid %d answered %s", os.Getuid(), c.who)
			case !strings.Contains(string(out), peerProbeRejected):
				t.Fatalf("probe as %s reported nothing:\n%s", c.who, out)
			}
		})
	}

	// Still serving its own uid after turning the others away.
	if err := pingHelper(socket); err != nil {
		t.Errorf("the helper stopped answering its own uid after rejecting others: %v", err)
	}
}

// probeBinary copies this test binary into dir (which other accounts must be
// able to traverse) so it can be re-run as them.
func probeBinary(t *testing.T, dir string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probe.test")
	if err := copyExecutable(self, probe); err != nil {
		t.Fatalf("copy test binary: %v", err)
	}
	return probe
}

// Environment of the TestHelperLoopProbe child process.
const (
	envLoopSocket   = "ABOX_E2E_LOOP_SOCKET"
	envLoopToken    = "ABOX_E2E_LOOP_TOKEN"
	envLoopInstance = "ABOX_E2E_LOOP_INSTANCE"
	envLoopIndex    = "ABOX_E2E_LOOP_INDEX"
	loopIterations  = 15
	loopProbeDone   = "LOOP-PROBE: done"
	loopProbeFailed = "LOOP-PROBE: failed:"
)

// helperLoop drives one helper through repeated apply/verify/remove cycles for
// this uid's bridge, checking the helper's own view after every step.
func helperLoop(socket, token, instance string, index int) error {
	conn, err := rpc.UnixDial(socket)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	client := rpc.NewEgressClientWithToken(conn, token)
	req := &rpc.EgressReq{
		Bridge: config.GenerateBridgeName(os.Getuid(), instance), Instance: instance,
		DnsPort: int32(46053 + index), HttpPort: int32(46080 + index), GuestDnsPort: 53,
		Gateway: fmt.Sprintf("10.10.%d.1", 240+index),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for i := range loopIterations {
		// Twice: a repeated apply must not stack a second set of rules.
		for range 2 {
			if _, err := client.Apply(ctx, req); err != nil {
				return fmt.Errorf("iteration %d: apply: %w", i, err)
			}
		}
		v, err := client.Verify(ctx, req)
		if err != nil {
			return fmt.Errorf("iteration %d: verify after apply: %w", i, err)
		}
		if !v.GetOk() {
			return fmt.Errorf("iteration %d: rules not in force after apply", i)
		}
		if _, err := client.Remove(ctx, req); err != nil {
			return fmt.Errorf("iteration %d: remove: %w", i, err)
		}
		v, err = client.Verify(ctx, req)
		if err != nil {
			return fmt.Errorf("iteration %d: verify after remove: %w", i, err)
		}
		if v.GetOk() {
			return fmt.Errorf("iteration %d: rules still in force after remove", i)
		}
	}
	return nil
}

// TestHelperLoopProbe is the child process of TestInGuestHelperLeak.
func TestHelperLoopProbe(t *testing.T) {
	socket := os.Getenv(envLoopSocket)
	if socket == "" {
		t.Skip("child process of TestInGuestHelperLeak")
	}
	index, _ := strconv.Atoi(os.Getenv(envLoopIndex))
	if err := helperLoop(socket, os.Getenv(envLoopToken), os.Getenv(envLoopInstance), index); err != nil {
		fmt.Printf("%s %v\n", loopProbeFailed, err)
		return
	}
	fmt.Println(loopProbeDone)
}

// TestInGuestHelperLeak runs three users' privilege helpers through
// apply/verify/remove cycles at the same time and checks what must hold
// however the calls interleave: each helper always sees its own rules in
// force after applying and gone after removing, no bridge ever has more than
// one jump per chain or two DNS redirects, and nothing is left afterwards
// (the leak check).
//
// The helpers rewrite shared iptables tables with check-then-insert and
// list-then-delete sequences. A pass here shows those did not trample each
// other in this run; it does not show they cannot.
func TestInGuestHelperLeak(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	users := []*otherUser{
		newGuestUser(t, env, secondUser),
		newGuestUser(t, env, thirdUser),
	}
	instance := nestedName("hlk")

	dir, err := os.MkdirTemp("", "abox-e2e-loop-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := probeBinary(t, dir)

	bridges := []string{config.GenerateBridgeName(os.Getuid(), instance)}
	for _, u := range users {
		bridges = append(bridges, config.GenerateBridgeName(u.uid, instance))
	}

	var wg sync.WaitGroup
	errs := make([]error, len(users)+1)
	wg.Go(func() { // the runner, against the suite's shared helper
		errs[0] = helperLoop(helperSocketEnv(), helperTokenEnv(), instance, 0)
	})
	for i, u := range users {
		wg.Go(func() {
			out, err := exec.Command("sudo", "-n", "-u", u.name, "env", "GO_TEST_SHORT=1",
				envLoopSocket+"="+u.socket, envLoopToken+"="+u.token, envLoopInstance+"="+instance,
				envLoopIndex+"="+strconv.Itoa(i+1),
				probe, "-test.run", "^TestHelperLoopProbe$", "-test.v").CombinedOutput()
			switch {
			case err != nil:
				errs[i+1] = fmt.Errorf("as %s: %w\n%s", u.name, err, out)
			case !strings.Contains(string(out), loopProbeDone):
				errs[i+1] = fmt.Errorf("as %s: probe did not finish\n%s", u.name, out)
			}
		})
	}

	// Meanwhile, sample the tables as root.
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	samples := 0
sampling:
	for {
		select {
		case <-done:
			break sampling
		default:
		}
		samples++
		for _, table := range []string{"filter", "nat", "mangle"} {
			out, err := exec.Command("sudo", "-n", "iptables", "-w", "-t", table, "-S").Output()
			if err != nil {
				// Not Fatal: the loops and their sudo children are still running,
				// and failing now would stop their helpers underneath them.
				t.Errorf("iptables -t %s -S: %v", table, err)
				<-done
				break sampling
			}
			for _, br := range bridges {
				counts := map[string]int{}
				for line := range strings.SplitSeq(string(out), "\n") {
					if f := strings.Fields(line); len(f) > 1 && f[0] == "-A" && strings.Contains(line, "-i "+br+" ") {
						counts[f[1]]++
					}
				}
				for chain, limit := range map[string]int{"INPUT": 1, "FORWARD": 1, "PREROUTING": 2} {
					if counts[chain] > limit {
						t.Errorf("bridge %s has %d %s rules in the %s table, want at most %d:\n%s", br, counts[chain], chain, table, limit, out)
					}
				}
			}
		}
	}
	for _, err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	t.Logf("%d users x %d cycles; tables sampled %d times", len(errs), loopIterations, samples)
}

// helperSocketEnv and helperTokenEnv return the suite's shared helper, which
// TestMain exports for the abox processes the tests start.
func helperSocketEnv() string { return os.Getenv(factory.EnvPrivilegeSocket) }
func helperTokenEnv() string  { return os.Getenv(factory.EnvPrivilegeToken) }
