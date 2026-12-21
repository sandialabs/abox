//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandialabs/abox/e2e/helperproc"
	"github.com/sandialabs/abox/internal/boxfile"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/pkg/cmd/factory"
)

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

// guestUserOpt adjusts newGuestUser.
type guestUserOpt func(*guestUserCfg)

type guestUserCfg struct {
	groups   []string
	noHelper bool
}

// inGroups adds the account to extra groups (it always gets libvirt).
func inGroups(g ...string) guestUserOpt {
	return func(c *guestUserCfg) { c.groups = append(c.groups, g...) }
}

// withoutHelper skips the sudo-started privilege helper, so the account's
// abox has to find one itself (the setuid abox-helper, or nothing).
func withoutHelper() guestUserOpt { return func(c *guestUserCfg) { c.noHelper = true } }

// asRoot runs a command through passwordless sudo and fails the test if it
// fails.
func asRoot(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("sudo %s: %v %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// newGuestUser creates a local account with libvirt access and a runtime dir,
// copies the abox binary somewhere that account can execute, and (unless
// withoutHelper) starts a privilege helper for its uid. It changes the machine
// it runs on, so callers must be behind requireGuest. The account is left in
// place: the machine is disposable, and later tests reuse it.
func newGuestUser(t *testing.T, env *testEnv, name string, opts ...guestUserOpt) *otherUser {
	t.Helper()
	cfg := guestUserCfg{groups: []string{"libvirt"}}
	for _, o := range opts {
		o(&cfg)
	}
	if _, err := user.Lookup(name); err != nil {
		asRoot(t, "useradd", "-m", "-s", "/bin/bash", name)
	}
	// libvirt access only, never the QEMU group (whatever group owns the
	// storage root: libvirt-qemu/qemu, or kvm on Debian/Ubuntu): the tests
	// check that these accounts cannot read each other's disks.
	asRoot(t, "usermod", "-aG", strings.Join(cfg.groups, ","), name)
	// abox only trusts a helper socket inside the caller's own runtime dir
	// (/run/user/<uid>), which exists only while the account has a session;
	// lingering keeps one.
	asRoot(t, "loginctl", "enable-linger", name)

	u, err := user.Lookup(name)
	if err != nil {
		t.Fatalf("user %q: %v", name, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	if uid == os.Getuid() {
		t.Fatalf("the account (%s) must differ from the one running the tests", name)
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

	runtimeDir := "/run/user/" + strconv.Itoa(uid)
	deadline := time.Now().Add(30 * time.Second)
	for exec.Command("sudo", "-n", "-u", name, "test", "-d", runtimeDir, "-a", "-O", runtimeDir).Run() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("%s has no runtime dir %s after enable-linger", name, runtimeDir)
		}
		time.Sleep(250 * time.Millisecond)
	}

	o := &otherUser{t: t, name: name, uid: uid, home: u.HomeDir, binary: bin}
	if !cfg.noHelper {
		o.startHelper(filepath.Join(runtimeDir, fmt.Sprintf("abox-e2e-mu-%d-%d.sock", os.Getpid(), time.Now().UnixNano()%1000000)))
	}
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

// startHelper runs a dedicated privilege helper whose --allowed-uid is this
// account, mirroring startSharedHelper for the runner's uid.
func (o *otherUser) startHelper(socket string) {
	o.t.Helper()
	o.socket = socket
	// The socket is inside the account's 0700 runtime dir, which the runner
	// cannot stat; poll as that account.
	o.token = startSudoHelper(o.t, o.binary, socket, o.uid, o.name)
}

// startSudoHelper starts `abox privilege-helper` as root for allowedUID on
// socket, waits for the socket (checking as account pollAs, or as the runner
// if empty), stops the helper when the test ends, and returns its token.
func startSudoHelper(t *testing.T, binary, socket string, allowedUID int, pollAs string) string {
	t.Helper()
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		t.Fatalf("token: %v", err)
	}
	token := hex.EncodeToString(tok)

	cmd := exec.Command("sudo", "-n", binary, "privilege-helper",
		"--socket", socket, "--allowed-uid", strconv.Itoa(allowedUID))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start a privilege helper for uid %d via sudo -n: %v", allowedUID, err)
	}
	_, _ = io.WriteString(stdin, token+"\n")
	_ = stdin.Close()
	t.Cleanup(func() {
		// Only the helper's allowed uid may call its Shutdown RPC.
		rpcToken := ""
		if allowedUID == os.Getuid() {
			rpcToken = token
		}
		helperproc.Stop(cmd, socket, rpcToken, t.Logf)
	})
	var probe *exec.Cmd
	deadline := time.Now().Add(30 * time.Second)
	for {
		if pollAs != "" {
			probe = exec.Command("sudo", "-n", "-u", pollAs, "test", "-S", socket)
		} else {
			probe = exec.Command("test", "-S", socket)
		}
		if probe.Run() == nil {
			return token
		}
		if time.Now().After(deadline) {
			t.Fatalf("helper socket %s did not appear", socket)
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
	}
	if o.socket != "" {
		envArgs = append(envArgs,
			factory.EnvPrivilegeSocket+"="+o.socket,
			factory.EnvPrivilegeToken+"="+o.token)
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

// can reports whether `test <op> path` holds for the other account. Use it only
// for type and existence tests (-e, -f, -L, -S), which come from stat(2). Not
// for permissions (-r, -w, -x): see access_test.go.
func (o *otherUser) can(op, path string) bool {
	return exec.Command("sudo", "-n", "-u", o.name, "test", op, path).Run() == nil
}

// sudo runs a command as the other account and fails the test if it fails.
func (o *otherUser) sudo(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("sudo", append([]string{"-n", "-u", o.name}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("as %s: %s: %v %s", o.name, strings.Join(args, " "), err, out)
	}
}

func virshState(dom string) string {
	out, _ := exec.Command("virsh", "-c", "qemu:///system", "domstate", dom).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// hostSideBase is the name of the blank base image the host-side multi-user
// test creates. The guest never boots, so the image only has to exist.
const hostSideBase = "e2e-blank"

// emulationTemplate returns abox's default libvirt domain template rewritten
// to run under QEMU software emulation instead of KVM, so the domain starts on
// hosts without /dev/kvm (cloud VMs, CI runners, a hardened abox guest). It is
// derived from the binary under test at run time, so it cannot drift from the
// default; every other hardening setting is kept. Emulation is far too slow to
// boot a guest in reasonable time, which is fine: callers never wait for one.
func emulationTemplate(t *testing.T, env *testEnv) string {
	t.Helper()
	tmpl := env.mustRun("overrides", "dump", "libvirt.template").Stdout
	for _, r := range []struct{ old, new string }{
		{"<domain type='kvm'", "<domain type='qemu'"},
		{"<cpu mode='host-model'>", "<cpu mode='custom' match='exact'>\n    <model fallback='allow'>qemu64</model>"},
		{"    <feature policy='disable' name='vmx'/>\n", ""},
		{"    <feature policy='disable' name='svm'/>\n", ""},
	} {
		if strings.Count(tmpl, r.old) != 1 {
			t.Fatalf("default domain template no longer contains exactly one %q; update emulationTemplate", r.old)
		}
		tmpl = strings.Replace(tmpl, r.old, r.new, 1)
	}
	return tmpl
}

// writeHostSideBoxfile writes abox.yaml plus the emulation template into dir
// and returns the abox.yaml path and its trust fingerprint (the custom
// template is security-relevant, so create needs --trust-boxfile). extra is
// appended to the YAML verbatim (e.g. "subnet: 10.10.77.0/24\n").
func writeHostSideBoxfile(t *testing.T, dir, name, tmpl, extra string) (string, string) {
	t.Helper()
	yaml := fmt.Sprintf("version: 1\nname: %s\ncpus: 1\nmemory: 256\ndisk: 1G\nbase: %s\noverrides:\n  libvirt:\n    template: domain.xml.tmpl\n%s", name, hostSideBase, extra)
	path := filepath.Join(dir, "abox.yaml")
	for file, content := range map[string]string{path: yaml, filepath.Join(dir, "domain.xml.tmpl"): tmpl} {
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
	}
	b, _, raw, err := boxfile.LoadFileRaw(path)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	return path, boxfile.TrustFingerprint(b, raw, dir)
}

// doctorLine returns the line of `abox doctor --plain` output for a check.
func doctorLine(out, check string) string {
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, check) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// blankDisk creates a small empty qcow2 and returns its path.
func blankDisk(t *testing.T) string {
	t.Helper()
	blank := filepath.Join(t.TempDir(), hostSideBase+".qcow2")
	if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", blank, "64M").CombinedOutput(); err != nil {
		t.Fatalf("qemu-img create: %v %s", err, out)
	}
	return blank
}

// installRunnerBlankBase gives the runner a blank disk as the hostSideBase
// base image, placed directly in its download dir (where `abox base pull` puts
// images), and removes it again when the test ends.
func installRunnerBlankBase(t *testing.T) {
	t.Helper()
	global, err := config.GetPaths("")
	if err != nil {
		t.Fatalf("config.GetPaths: %v", err)
	}
	base := filepath.Join(global.UserBaseImages, hostSideBase+".qcow2")
	if err := os.MkdirAll(global.UserBaseImages, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := copyExecutable(blankDisk(t), base); err != nil {
		t.Fatalf("install blank base: %v", err)
	}
	// abox copies it into the storage root on first use; libvirt may have
	// chowned that copy, but the directory is still the runner's.
	stored := filepath.Join(config.LibvirtStorageDir(), "base", hostSideBase+".qcow2")
	t.Cleanup(func() { _ = os.Remove(base); _ = os.Remove(stored) })
}

// installBlankBase does the same for this account.
func (o *otherUser) installBlankBase(t *testing.T) {
	t.Helper()
	baseDir := filepath.Join(o.home, ".local/share/abox/base")
	base := filepath.Join(baseDir, hostSideBase+".qcow2")
	shared := filepath.Join(filepath.Dir(o.binary), hostSideBase+".qcow2")
	if err := copyExecutable(blankDisk(t), shared); err != nil {
		t.Fatalf("stage blank base: %v", err)
	}
	o.sudo(t, "mkdir", "-p", baseDir)
	o.sudo(t, "cp", shared, base)
	stored := fmt.Sprintf("%s/%d/base/%s.qcow2", config.LibvirtImagesDir, o.uid, hostSideBase)
	t.Cleanup(func() { _ = exec.Command("sudo", "-n", "-u", o.name, "rm", "-f", base, stored).Run() })
}

// createEmulated creates (does not start) an emulated blank-disk instance for
// the runner and registers its removal.
func createEmulated(t *testing.T, env *testEnv, name, tmpl, extra string) *runResult {
	t.Helper()
	yaml, trust := writeHostSideBoxfile(t, t.TempDir(), name, tmpl, extra)
	inst := &testInstance{env: env, name: name, t: t}
	t.Cleanup(inst.cleanup)
	return env.runWithTimeout(longTimeout, "create", "--from-file", yaml, "--trust-boxfile", trust)
}

// createEmulated does the same as this account.
func (o *otherUser) createEmulated(t *testing.T, name, tmpl, extra string) *runResult {
	t.Helper()
	dir, err := os.MkdirTemp(filepath.Dir(o.binary), "box-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	yaml, trust := writeHostSideBoxfile(t, dir, name, tmpl, extra)
	t.Cleanup(func() {
		o.run(defaultTimeout, "stop", "--force", name)
		o.run(defaultTimeout, "remove", "--force", name)
	})
	return o.run(longTimeout, "create", "--from-file", yaml, "--trust-boxfile", trust)
}

// mustOK fails the test unless the command succeeded.
func mustOK(t *testing.T, what string, r *runResult) *runResult {
	t.Helper()
	if !r.Success() {
		t.Fatalf("%s failed: %v\nstdout: %s\nstderr: %s", what, r.Err, r.Stdout, r.Stderr)
	}
	return r
}

// nestedName returns a unique instance name for an in-guest test.
func nestedName(tag string) string {
	return fmt.Sprintf("%s%s%d", testInstancePrefix, tag, time.Now().UnixNano()%1000000)
}

// TestInGuestMultiUser runs two local accounts with same-named instances on one
// libvirt host and checks, entirely from that host, that neither can observe or
// disturb the other:
//
//   - per-user domain, bridge, nwfilter and subnet;
//   - instance data, sockets and disks private in both directions;
//   - the second user stopping and removing its instance leaves the runner's
//     domain running, its filter daemons up, its nwfilter bound and unchanged,
//     and its host firewall rules in force;
//   - with its own instance gone, the second user's commands for that name fail
//     instead of reaching the runner's instance.
//
// Nothing here needs a guest OS, so the domains run under QEMU software
// emulation from a blank disk and `abox start --no-wait` does not wait for a
// boot: no KVM, no base image download. That a guest behind these rules is
// actually confined is the single-user security tests' job (security_test.go);
// this test's question is whether the rules survive another user.
func TestInGuestMultiUser(t *testing.T) {
	requireGuest(t)
	leakCheck(t)

	env := newTestEnv(t)
	other := newGuestUser(t, env, secondUser)

	installRunnerBlankBase(t)
	other.installBlankBase(t)

	name := nestedName("muh")
	diagnoseOnFailure(t, env, name)
	tmpl := emulationTemplate(t, env)
	mustOK(t, "runner's create", createEmulated(t, env, name, tmpl, ""))
	mustOK(t, "second user's create", other.createEmulated(t, name, tmpl, ""))

	// Start both at once. Nothing boots, so don't wait for SSH.
	var wg sync.WaitGroup
	var aStart, bStart *runResult
	wg.Add(2)
	go func() { defer wg.Done(); aStart = env.runWithTimeout(longTimeout, "start", "--no-wait", name) }()
	go func() { defer wg.Done(); bStart = other.run(longTimeout, "start", "--no-wait", name) }()
	wg.Wait()
	if !aStart.Success() {
		t.Fatalf("runner's start failed: %v\n%s\n%s", aStart.Err, aStart.Stdout, aStart.Stderr)
	}
	if !bStart.Success() {
		t.Fatalf("second user's start failed: %v\n%s\n%s", bStart.Err, bStart.Stdout, bStart.Stderr)
	}

	aDom, bDom := config.DomainNameFor(os.Getuid(), name), config.DomainNameFor(other.uid, name)
	aBridge, bBridge := config.GenerateBridgeName(os.Getuid(), name), config.GenerateBridgeName(other.uid, name)
	aFilter, bFilter := config.FilterNameFor(os.Getuid(), name), config.FilterNameFor(other.uid, name)
	aInst, aPaths, err := config.Load(name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	t.Run("distinct-resources", func(t *testing.T) {
		if aDom == bDom || aBridge == bBridge || aFilter == bFilter {
			t.Fatalf("per-user names collide: dom %s/%s bridge %s/%s nwfilter %s/%s", aDom, bDom, aBridge, bBridge, aFilter, bFilter)
		}
		for dom, filter := range map[string]string{aDom: aFilter, bDom: bFilter} {
			if !domainHasFilterRef(dom, filter) {
				t.Errorf("domain %s is not bound to its nwfilter %s", dom, filter)
			}
		}
		for _, d := range []string{aDom, bDom} {
			if s := virshState(d); s != "running" {
				t.Errorf("domain %s state = %q, want running", d, s)
			}
		}
		if aInst.Bridge != aBridge {
			t.Errorf("runner's bridge = %s, want per-user %s", aInst.Bridge, aBridge)
		}
		for _, br := range []string{aBridge, bBridge} {
			if err := exec.Command("ip", "link", "show", br).Run(); err != nil {
				t.Errorf("bridge %s does not exist on the host: %v", br, err)
			}
		}
		bStatus := mustOK(t, "other user's status", other.run(defaultTimeout, "status", name)).Stdout
		if strings.Contains(bStatus, aInst.Subnet) {
			t.Errorf("second user's instance reports the runner's subnet %s:\n%s", aInst.Subnet, bStatus)
		}
	})

	t.Run("private-data", func(t *testing.T) {
		// The runner tries to open the second user's files itself (see
		// access_test.go for why not `sudo -u … test`). Both instances come from
		// the same code, so one direction covers both.
		//
		// The second user's paths are the runner's, moved onto that account:
		// it runs abox with only HOME and XDG_RUNTIME_DIR set (run), and its
		// libvirt storage root is keyed on its uid.
		rebases := [][2]string{
			{aPaths.Base, filepath.Join(other.home, ".local/share/abox")},
			{"/run/user/" + strconv.Itoa(os.Getuid()), "/run/user/" + strconv.Itoa(other.uid)},
			{config.LibvirtStorageDir(), filepath.Join(config.LibvirtImagesDir, strconv.Itoa(other.uid))},
		}
		rebase := func(p string) string {
			for _, r := range rebases {
				if rest, ok := strings.CutPrefix(p, r[0]+"/"); ok {
					return filepath.Join(r[1], rest)
				}
			}
			t.Fatalf("%s is under none of %v; cannot work out the second user's equivalent", p, rebases)
			return ""
		}

		// What would grant access other than the owner bits: the second user's
		// own group, and the storage root's group (the QEMU group, kvm on
		// Debian/Ubuntu), which can read and write its disks.
		bUser, err := user.Lookup(other.name)
		if err != nil {
			t.Fatal(err)
		}
		bGID, _ := strconv.Atoi(bUser.Gid)
		storageGID, err := strconv.Atoi(strings.TrimSpace(asRoot(t, "stat", "-c", "%g",
			filepath.Join(config.LibvirtImagesDir, strconv.Itoa(other.uid)))))
		if err != nil {
			t.Fatalf("storage root gid: %v", err)
		}
		requireNoAccessGroups(t, bGID, storageGID)

		// Mostly the 0700 home and runtime directories, and the group-only
		// storage root, are what refuse these.
		for _, p := range []string{
			aPaths.SSHKey, aPaths.CAKey, aPaths.Config, aPaths.Allowlist, aPaths.Disk,
			aPaths.DNSSocket, aPaths.HTTPSocket, aPaths.DNSPIDFile, aPaths.HTTPPIDFile,
		} {
			wantNoAccess(t, rebase(p))
		}
	})

	t.Run("runner-healthy-before-teardown", func(t *testing.T) {
		assertHostSideHealthy(t, env, name, aDom, aFilter)
	})
	aFilterBefore, err := nwfilterXML(aFilter)
	if err != nil {
		t.Fatalf("runner's nwfilter %s: %v", aFilter, err)
	}

	// The second user tears its same-named instance down completely.
	mustOK(t, "other user's stop", other.run(defaultTimeout, "stop", "--force", name))
	mustOK(t, "other user's remove", other.run(defaultTimeout, "remove", "--force", name))

	t.Run("runner-unaffected-by-other-teardown", func(t *testing.T) {
		if s := virshState(bDom); !strings.Contains(s, "failed to get domain") && !strings.Contains(s, "Domain not found") {
			t.Errorf("second user's domain %s still exists after remove: %q", bDom, s)
		}
		if _, err := nwfilterXML(bFilter); err == nil {
			t.Errorf("second user's nwfilter %s still exists after remove", bFilter)
		}
		// With its own instance gone, the name must not resolve to the runner's.
		for _, args := range [][]string{{"stop", "--force", name}, {"remove", "--force", name}, {"status", name}} {
			if r := other.run(defaultTimeout, args...); r.Success() {
				t.Errorf("second user's `abox %s` succeeded with no instance of its own:\n%s", strings.Join(args, " "), r.Stdout)
			}
		}
		// Checked after those commands as well as after the teardown: a command
		// that failed may still have taken something of the runner's with it.
		assertHostSideHealthy(t, env, name, aDom, aFilter)
		if after, err := nwfilterXML(aFilter); err != nil {
			t.Errorf("runner's nwfilter %s is gone after the other user's teardown: %v", aFilter, err)
		} else if after != aFilterBefore {
			t.Errorf("runner's nwfilter %s changed across the other user's teardown\nbefore:\n%s\nafter:\n%s", aFilter, aFilterBefore, after)
		}
		if err := exec.Command("ip", "link", "show", aBridge).Run(); err != nil {
			t.Errorf("runner's bridge %s is gone after the other user's teardown: %v", aBridge, err)
		}
	})
}

// nwfilterXML returns libvirt's definition of an nwfilter.
func nwfilterXML(filter string) (string, error) {
	out, err := exec.Command("virsh", "-c", "qemu:///system", "nwfilter-dumpxml", filter).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// domainHasFilterRef reports whether the live domain's interface is bound to
// the nwfilter. `abox doctor` only checks that the filter is defined.
func domainHasFilterRef(dom, filter string) bool {
	out, _ := exec.Command("virsh", "-c", "qemu:///system", "dumpxml", dom).CombinedOutput()
	return strings.Contains(string(out), "<filterref filter='"+filter+"'")
}

// assertHostSideHealthy checks, from the host only, that the instance's domain
// is running and bound to its nwfilter, its filter daemons are up and its
// egress enforcement is in place. The egress checks come from `abox doctor`,
// which asks the privilege helper whether the live host firewall rules match.
// doctor's exit status is ignored: it also grades things this test
// deliberately lacks (a booted guest, KVM).
func assertHostSideHealthy(t *testing.T, env *testEnv, name, dom, filter string) {
	t.Helper()
	if s := virshState(dom); s != "running" {
		t.Fatalf("domain %s is %q, want running", dom, s)
	}
	if !domainHasFilterRef(dom, filter) {
		t.Errorf("domain %s is no longer bound to its nwfilter %s", dom, filter)
	}
	out := env.sub(t).run("doctor", name, "--plain").Stdout
	for _, check := range []string{
		"DNS filter running", "HTTP filter running",
		"Egress filter defined", "Egress enforcement active",
	} {
		if line := doctorLine(out, check); !strings.HasPrefix(line, "✓") {
			t.Errorf("doctor check %q did not pass: %q\nfull output:\n%s", check, line, out)
		}
	}
}
