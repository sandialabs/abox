//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/config"
	fwdshared "github.com/sandialabs/abox/pkg/cmd/forward/shared"
)

// runningVMTests are the tests that need only a default instance that is
// running, and so share one: booting a VM is most of what such a test would
// otherwise cost. A test belongs here if it never stops the instance and
// leaves nothing behind that resetRunningVM does not undo. One that restarts
// the instance, or creates it with other options, is a top-level test with an
// instance of its own (bootInstance).
//
// testPassiveModeCaptures stays last: it resolves example.org with filtering
// off, and a guest that caches the answer would then pass it to the tests
// that expect example.org to be blocked.
var runningVMTests = []struct {
	name string
	fn   func(t *testing.T, inst *testInstance)
}{
	{"AllowlistManagement", testAllowlistManagement},
	{"DNSFilterStatus", testDNSFilterStatus},
	{"HTTPFilterStatus", testHTTPFilterStatus},
	{"NetFilterCommand", testNetFilterCommand},
	{"AllowlistReload", testAllowlistReload},
	{"DNSBlocking", testDNSBlocking},
	{"NetProfile", testNetProfile},
	{"AllowlistAffectsTraffic", testAllowlistAffectsTraffic},
	{"FilteredNetworkAllowsProxy", testFilteredNetworkAllowsProxy},
	{"NetworkBlocksDirectAccess", testNetworkBlocksDirectAccess},
	{"MITM_Enabled", testMITMEnabled},
	{"MITM_CATrustedInVM", testMITMCATrustedInVM},
	{"MITM_HTTPSAllowedDomain", testMITMHTTPSAllowedDomain},
	{"MITM_HTTP2AllowedDomain", testMITMHTTP2AllowedDomain},
	{"MITM_HTTPSBlockedDomain", testMITMHTTPSBlockedDomain},
	{"HTTPBlocksNonAllowlisted", testHTTPBlocksNonAllowlisted},
	{"DirectTCPToPublicIPDenied", testDirectTCPToPublicIPDenied},
	{"PublicDNSResolverDenied", testPublicDNSResolverDenied},
	{"GuestToHostNonFilterPortIsolation", testGuestToHostNonFilterPortIsolation},
	{"EgressFailClosedRegression", testEgressFailClosedRegression},
	{"Forward", testForward},
	{"ForwardReverse", testForwardReverse},
	{"Mount", testMount},
	{"Provision", testProvision},
	{"FilterCrashRecovery", testFilterCrashRecovery},
	// Jumps the guest clock, so after everything that does not need to follow it.
	{"Timesync", testTimesync},
	{"PassiveModeCaptures", testPassiveModeCaptures},
}

// TestRunningVM runs runningVMTests as subtests against one instance. Between
// subtests the instance is put back the way it booted; after a subtest that
// failed, or a reset that did, it is removed and the next subtest boots a new
// one, so that one failure is not followed by others caused only by the state
// it left.
//
// To run one: go test -tags e2e ./e2e -run 'TestRunningVM/DNSBlocking'
func TestRunningVM(t *testing.T) {
	requireVMHost(t)
	env := newTestEnv(t)

	var (
		name       string // the shared instance; "" when the next subtest must boot one
		allowlist  []byte // its allowlist file as it was at boot
		bootFailed bool
	)
	t.Cleanup(func() {
		if name != "" {
			(&testInstance{env: env, name: name, t: t}).cleanup()
		}
	})

	for _, tc := range runningVMTests {
		// t.Run also returns true for a subtest that -run filtered out.
		ran := false
		t.Run(tc.name, func(t *testing.T) {
			ran = true
			if bootFailed {
				t.Fatal("the shared instance could not be booted for an earlier subtest")
			}
			booted := name != ""
			inst := &testInstance{env: env.sub(t), name: name, t: t}
			if !booted {
				inst.name = uniqueTestName()
			}
			// Cleanups run last-registered-first: the subtest's own, then the
			// diagnostics, then the removal.
			t.Cleanup(func() {
				if t.Failed() {
					inst.cleanup()
					name = ""
				}
			})
			diagnoseOnFailure(t, inst.env, inst.name)

			if !booted {
				bootFailed = true
				inst.create()
				inst.start()
				inst.mustBeReady()
				allowlist = readAllowlistFile(t, inst.name)
				bootFailed = false
				name = inst.name
			}
			tc.fn(t, inst)
		})
		if !ran || name == "" {
			continue
		}
		inst := &testInstance{env: env, name: name, t: t}
		if err := resetRunningVM(inst, allowlist); err != nil {
			t.Errorf("could not reset the shared instance after %s: %v", tc.name, err)
			dumpInstanceDiagnostics(t, env, name)
			inst.cleanup()
			name = ""
		}
	}
}

// readAllowlistFile returns the contents of the instance's allowlist file.
func readAllowlistFile(t *testing.T, name string) []byte {
	t.Helper()
	_, paths, err := config.Load(name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	data, err := os.ReadFile(paths.Allowlist)
	if err != nil {
		t.Fatalf("reading the allowlist file: %v", err)
	}
	return data
}

// resetRunningVM undoes what a runningVMTests subtest may leave on the shared
// instance: the filter mode, the allowlist (put back to the given contents),
// mounts and port forwards. Files a test wrote in the guest stay.
func resetRunningVM(inst *testInstance, allowlist []byte) error {
	env := inst.env
	_, paths, err := config.Load(inst.name)
	if err != nil {
		return fmt.Errorf("config.Load: %w", err)
	}

	var errs []error
	check := func(what string, r *runResult) {
		if !r.Success() {
			errs = append(errs, fmt.Errorf("%s: %w\n%s%s", what, r.Err, r.Stdout, r.Stderr))
		}
	}

	check("set the filter mode to active", env.run("net", "filter", inst.name, "active"))

	if err := os.WriteFile(paths.Allowlist, allowlist, 0o600); err != nil {
		errs = append(errs, fmt.Errorf("restore the allowlist file: %w", err))
	}
	check("reload the allowlist", env.run("allowlist", "reload", inst.name))
	// The reload reports failure only when both filters refuse it.
	for _, filter := range []string{"dns", "http"} {
		check("ask the "+filter+" filter for its status", env.run(filter, "status", inst.name))
	}

	// Fails when nothing is mounted, which is the usual case.
	env.run("unmount", inst.name)

	forwards, err := fwdshared.LoadForwards(paths.Instance)
	if err != nil {
		errs = append(errs, fmt.Errorf("load the forward records: %w", err))
	} else {
		for _, f := range forwards.Forwards {
			port := strconv.Itoa(f.HostPort)
			check("remove the forward on port "+port, env.run("forward", "remove", inst.name, port))
		}
	}
	return errors.Join(errs...)
}

// TestRequiresRunning checks that the commands that need a running guest
// refuse an instance that is not running, and say why. The instance is created
// and never started, so the test boots nothing.
func TestRequiresRunning(t *testing.T) {
	requireVMHost(t)

	env := newTestEnv(t)
	inst := env.newTestInstance()
	inst.create()

	script := filepath.Join(t.TempDir(), "noop.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\n"), 0o755); err != nil {
		t.Fatalf("write %s: %v", script, err)
	}
	mountPoint := filepath.Join(t.TempDir(), "stopped-mount")

	for _, tc := range []struct {
		name string
		skip func(*testing.T)
		args []string
	}{
		{name: "forward", args: []string{"forward", "add", inst.name, strconv.Itoa(freeHostPort(t)) + ":82"}},
		{name: "mount", skip: skipIfNoSSHFS, args: []string{"mount", "add", inst.name, mountPoint}},
		{name: "provision", args: []string{"provision", inst.name, "-s", script}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skip != nil {
				tc.skip(t)
			}
			env := env.sub(t)
			result := env.run(tc.args...)
			if result.Success() {
				t.Errorf("abox %s succeeded on an instance that is not running", tc.name)
				if tc.name == "mount" {
					env.run("unmount", mountPoint)
				}
			}
			output := result.Stdout + result.Stderr
			if !strings.Contains(output, "not running") && !strings.Contains(output, "must be running") {
				t.Errorf("Expected error about instance not running, got: %s", output)
			}
		})
	}
}
