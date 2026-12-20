package start

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/backend/mock"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

func TestNewCmdStart_FlagParsing(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdStart(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"myvm"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	if len(gotOpts.Names) != 1 || gotOpts.Names[0] != "myvm" {
		t.Errorf("Names = %v, want [myvm]", gotOpts.Names)
	}
	if gotOpts.NoWait {
		t.Error("NoWait = true without --no-wait")
	}

	cmd = NewCmdStart(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"--no-wait", "myvm"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !gotOpts.NoWait {
		t.Error("NoWait = false with --no-wait")
	}
}

func TestNewCmdStart_RequiresName(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	cmd := NewCmdStart(f, func(o *Options) error {
		t.Fatal("runF should not be called")
		return nil
	})
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when no name provided")
	}
}

// testInstance returns a minimal instance with monitoring disabled so
// startVMAndApplyFilter exercises only the VM-start + egress-apply seam
// (no monitor daemon spawn, no cloud-init).
func testInstance() *config.Instance {
	return &config.Instance{
		Name:    "fcvm",
		Bridge:  "abox-fcvm",
		Monitor: config.MonitorConfig{Enabled: false},
	}
}

// TestStartVMAndApplyFilter_FailClosedOnApplyError verifies the security-critical
// fail-closed invariant: if EgressController().Apply fails AFTER the VM has
// started, startVMAndApplyFilter force-stops the VM (so no unfiltered sandbox is
// left running) and returns the original Apply error.
func TestStartVMAndApplyFilter_FailClosedOnApplyError(t *testing.T) {
	applyErr := errors.New("boom: could not install pf anchor")

	var (
		vmStarted     bool
		forceStopSeen bool
	)

	vm := &mock.VMManager{
		StartFunc: func(ctx context.Context, name string) error {
			vmStarted = true
			return nil
		},
		ForceStopFunc: func(ctx context.Context, name string) error {
			forceStopSeen = true
			return nil
		},
	}
	ec := &mock.EgressController{
		ApplyFunc: func(ctx context.Context, inst *config.Instance) error {
			return applyErr
		},
	}
	be := &mock.Backend{
		VMFunc:               func() backend.VMManager { return vm },
		EgressControllerFunc: func() backend.EgressController { return ec },
	}

	var buf bytes.Buffer
	err := startVMAndApplyFilter(context.Background(), &buf, &buf, be, "fcvm", testInstance(), &config.Paths{})

	if err == nil {
		t.Fatal("expected an error when Apply fails, got nil")
	}
	if !errors.Is(err, applyErr) {
		t.Errorf("expected returned error to wrap the original Apply error, got: %v", err)
	}
	if !vmStarted {
		t.Error("expected the VM to have been started before Apply was attempted")
	}
	if !forceStopSeen {
		t.Error("fail-closed violated: VM().ForceStop was not called after Apply failed")
	}
}

// TestStartVMAndApplyFilter_ForceStopErrorDoesNotMaskApplyError verifies that when
// the fail-closed ForceStop itself fails, the original (more actionable) Apply
// error is still what the caller sees.
func TestStartVMAndApplyFilter_ForceStopErrorDoesNotMaskApplyError(t *testing.T) {
	applyErr := errors.New("boom: apply failed")

	vm := &mock.VMManager{
		ForceStopFunc: func(ctx context.Context, name string) error {
			return errors.New("force stop also failed")
		},
	}
	ec := &mock.EgressController{
		ApplyFunc: func(ctx context.Context, inst *config.Instance) error {
			return applyErr
		},
	}
	be := &mock.Backend{
		VMFunc:               func() backend.VMManager { return vm },
		EgressControllerFunc: func() backend.EgressController { return ec },
	}

	var buf bytes.Buffer
	err := startVMAndApplyFilter(context.Background(), &buf, &buf, be, "fcvm", testInstance(), &config.Paths{})

	if !errors.Is(err, applyErr) {
		t.Errorf("expected the original Apply error to be surfaced, got: %v", err)
	}
	// A best-effort force-stop failure must still warn the user in the output.
	if !strings.Contains(buf.String(), "could not stop VM") {
		t.Errorf("expected a warning about the failed force-stop in output, got:\n%s", buf.String())
	}
}

// TestStartVMAndApplyFilter_NoEgressControllerNoForceStop verifies the nil-gate:
// when a backend has no EgressController, startVMAndApplyFilter must not attempt
// Apply and must NOT force-stop the (successfully started) VM.
func TestStartVMAndApplyFilter_NoEgressControllerNoForceStop(t *testing.T) {
	var forceStopSeen bool
	vm := &mock.VMManager{
		ForceStopFunc: func(ctx context.Context, name string) error {
			forceStopSeen = true
			return nil
		},
	}
	be := &mock.Backend{
		VMFunc:               func() backend.VMManager { return vm },
		EgressControllerFunc: func() backend.EgressController { return nil },
	}

	var buf bytes.Buffer
	err := startVMAndApplyFilter(context.Background(), &buf, &buf, be, "fcvm", testInstance(), &config.Paths{})

	if err != nil {
		t.Fatalf("expected no error when there is no egress controller, got: %v", err)
	}
	if forceStopSeen {
		t.Error("VM was force-stopped even though no egress enforcement applies")
	}
}

// stubDaemonStarts replaces the daemon-start seams with no-ops (so recoverDaemons
// tests spawn no real child processes) and installs the given ApplyFiltered
// stand-in, restoring all four seams on cleanup.
func stubDaemonStarts(t *testing.T, apply func(w io.Writer, name string, be backend.Backend, brief bool) error) {
	t.Helper()
	origDNS, origHTTP, origMon, origApply := startDNSFilterFn, startHTTPFilterFn, startMonitorDaemonFn, applyFilteredFn
	t.Cleanup(func() {
		startDNSFilterFn, startHTTPFilterFn, startMonitorDaemonFn, applyFilteredFn = origDNS, origHTTP, origMon, origApply
	})
	noop := func(w io.Writer, name string, paths *config.Paths, logLevel string) error { return nil }
	startDNSFilterFn = noop
	startHTTPFilterFn = noop
	startMonitorDaemonFn = func(w io.Writer, name string, paths *config.Paths) error { return nil }
	applyFilteredFn = apply
}

// TestRecoverDaemons_ReassertsEgress verifies that when the backend enforces
// egress, recoverDaemons re-asserts host egress via ApplyFiltered. This path is
// the ONLY egress re-assertion on `abox start` against an already-running VM, and
// darwin's marker-based VerifyEnforced explicitly relies on it.
func TestRecoverDaemons_ReassertsEgress(t *testing.T) {
	var applyCalled bool
	stubDaemonStarts(t, func(w io.Writer, name string, be backend.Backend, brief bool) error {
		applyCalled = true
		return nil
	})
	be := &mock.Backend{
		EgressControllerFunc: func() backend.EgressController { return &mock.EgressController{} },
	}

	var buf bytes.Buffer
	if err := recoverDaemons(&buf, &buf, be, "fcvm", testInstance(), &config.Paths{}, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !applyCalled {
		t.Error("egress re-assert (ApplyFiltered) was not invoked for an egress-enforcing backend")
	}
}

// TestRecoverDaemons_NoEgressControllerSkipsReassert verifies the nil-gate: a
// backend with no EgressController must not attempt the egress re-assert.
func TestRecoverDaemons_NoEgressControllerSkipsReassert(t *testing.T) {
	var applyCalled bool
	stubDaemonStarts(t, func(w io.Writer, name string, be backend.Backend, brief bool) error {
		applyCalled = true
		return nil
	})
	be := &mock.Backend{
		EgressControllerFunc: func() backend.EgressController { return nil },
	}

	var buf bytes.Buffer
	if err := recoverDaemons(&buf, &buf, be, "fcvm", testInstance(), &config.Paths{}, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if applyCalled {
		t.Error("ApplyFiltered was invoked for a backend with no egress controller")
	}
}

// TestRecoverDaemons_ApplyFilteredErrorWrapped verifies a re-assert failure is
// wrapped and surfaced (not swallowed) — a regression here would silently leave a
// restarted instance without its host egress rules re-loaded.
func TestRecoverDaemons_ApplyFilteredErrorWrapped(t *testing.T) {
	applyErr := errors.New("boom: could not re-load egress rules")
	stubDaemonStarts(t, func(w io.Writer, name string, be backend.Backend, brief bool) error {
		return applyErr
	})
	be := &mock.Backend{
		EgressControllerFunc: func() backend.EgressController { return &mock.EgressController{} },
	}

	var buf bytes.Buffer
	err := recoverDaemons(&buf, &buf, be, "fcvm", testInstance(), &config.Paths{}, true)
	if !errors.Is(err, applyErr) {
		t.Errorf("expected the ApplyFiltered error to be wrapped and returned, got: %v", err)
	}
}

// TestRecoverDaemons_RuntimeDirErrRefused: recovery re-binds daemon sockets, so
// a recorded private-runtime-dir provisioning failure must surface, not spawn
// daemons onto unusable paths.
func TestRecoverDaemons_RuntimeDirErrRefused(t *testing.T) {
	stubDaemonStarts(t, func(w io.Writer, name string, be backend.Backend, brief bool) error { return nil })
	be := &mock.Backend{
		EgressControllerFunc: func() backend.EgressController { return nil },
	}
	rdErr := errors.New("no private runtime directory")
	var buf bytes.Buffer
	if err := recoverDaemons(&buf, &buf, be, "fcvm", testInstance(), &config.Paths{RuntimeDirErr: rdErr}, true); !errors.Is(err, rdErr) {
		t.Fatalf("recoverDaemons = %v, want the recorded runtime-dir error", err)
	}
}

// TestStartVMAndApplyFilter_SuccessKeepsVMRunning verifies the happy path: when
// Apply succeeds, the VM is left running and no force-stop occurs.
func TestStartVMAndApplyFilter_SuccessKeepsVMRunning(t *testing.T) {
	var (
		applyCalled   bool
		forceStopSeen bool
	)
	vm := &mock.VMManager{
		ForceStopFunc: func(ctx context.Context, name string) error {
			forceStopSeen = true
			return nil
		},
	}
	ec := &mock.EgressController{
		ApplyFunc: func(ctx context.Context, inst *config.Instance) error {
			applyCalled = true
			return nil
		},
	}
	be := &mock.Backend{
		VMFunc:               func() backend.VMManager { return vm },
		EgressControllerFunc: func() backend.EgressController { return ec },
	}

	var buf bytes.Buffer
	if err := startVMAndApplyFilter(context.Background(), &buf, &buf, be, "fcvm", testInstance(), &config.Paths{}); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if !applyCalled {
		t.Error("expected egress Apply to be called")
	}
	if forceStopSeen {
		t.Error("VM was force-stopped on the success path")
	}
}

// swapResumeRecheckDelay zeroes the post-resume recheck wait for tests.
func swapResumeRecheckDelay(t *testing.T) {
	t.Helper()
	prev := resumeRecheckDelay
	resumeRecheckDelay = 0
	t.Cleanup(func() { resumeRecheckDelay = prev })
}

func TestResumePausedVM_Success(t *testing.T) {
	swapResumeRecheckDelay(t)

	resumeCalls := 0
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			resumeCalls++
			return nil
		},
		StateFunc: func(name string) backend.VMState {
			if resumeCalls > 0 {
				return backend.VMStateRunning
			}
			return backend.VMStatePaused
		},
	}
	be := &mock.Backend{VMFunc: func() backend.VMManager { return vm }}

	var buf bytes.Buffer
	if err := resumePausedVM(context.Background(), &buf, be, "fcvm"); err != nil {
		t.Fatalf("resumePausedVM: %v", err)
	}
	if resumeCalls != 1 {
		t.Errorf("Resume called %d times, want 1", resumeCalls)
	}
	if !strings.Contains(buf.String(), "resuming") {
		t.Errorf("output missing resume notice: %q", buf.String())
	}
}

// stubReconcile replaces reconcileUserResourcesFn with a recorder.
func stubReconcile(t *testing.T, calls *[]bool) {
	t.Helper()
	orig := reconcileUserResourcesFn
	t.Cleanup(func() { reconcileUserResourcesFn = orig })
	reconcileUserResourcesFn = func(_, _ io.Writer, _ *config.Instance, _ *config.Paths, freshBoot bool) {
		*calls = append(*calls, freshBoot)
	}
}

// TestStartPausedVM_ReconcilesUserResources: mounts and forwards are the most
// likely things to have died while the guest was paused, so resuming must
// reconcile them, as on an already-running VM (not a fresh boot).
func TestStartPausedVM_ReconcilesUserResources(t *testing.T) {
	swapResumeRecheckDelay(t)
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error { return nil })
	var reconciled []bool
	stubReconcile(t, &reconciled)

	resumed := false
	vm := &mock.VMManager{
		ResumeFunc: func(context.Context, string) error { resumed = true; return nil },
		StateFunc: func(string) backend.VMState {
			if resumed {
				return backend.VMStateRunning
			}
			return backend.VMStatePaused
		},
	}
	be := &mock.Backend{VMFunc: func() backend.VMManager { return vm }}

	var buf bytes.Buffer
	if err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", testInstance(), &config.Paths{}, true); err != nil {
		t.Fatalf("startPausedVM: %v", err)
	}
	if len(reconciled) != 1 || reconciled[0] {
		t.Errorf("reconcile calls (freshBoot) = %v, want [false]", reconciled)
	}
}

// TestStartPausedVM_ResumeFailureSkipsReconcile: nothing is reconciled against
// a guest that is still paused.
func TestStartPausedVM_ResumeFailureSkipsReconcile(t *testing.T) {
	swapResumeRecheckDelay(t)
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error { return nil })
	var reconciled []bool
	stubReconcile(t, &reconciled)

	vm := &mock.VMManager{
		ResumeFunc: func(context.Context, string) error { return errors.New("resume refused") },
		StateFunc:  func(string) backend.VMState { return backend.VMStatePaused },
	}
	be := &mock.Backend{VMFunc: func() backend.VMManager { return vm }}

	var buf bytes.Buffer
	if err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", testInstance(), &config.Paths{}, true); err == nil {
		t.Fatal("startPausedVM succeeded despite resume failure")
	}
	if len(reconciled) != 0 {
		t.Errorf("reconcile ran after a failed resume: %v", reconciled)
	}
}

// pausedEgressBackend returns a backend whose VM starts paused and reports
// running after Resume, with a ForceStop recorder and an egress controller (so
// recoverDaemons re-asserts egress through the applyFilteredFn seam). Each
// lifecycle step is appended to *order.
func pausedEgressBackend(order *[]string) *mock.Backend {
	return pausedEgressBackendVerified(order, true)
}

// pausedEgressBackendVerified is pausedEgressBackend whose authoritative
// VerifyEnforced reports intact.
func pausedEgressBackendVerified(order *[]string, intact bool) *mock.Backend {
	ec := &mock.EgressController{
		VerifyEnforcedFunc: func(context.Context, *config.Instance) (bool, error) {
			*order = append(*order, "verify")
			return intact, nil
		},
	}
	resumed := false
	vm := &mock.VMManager{
		ResumeFunc: func(context.Context, string) error {
			resumed = true
			*order = append(*order, "resume")
			return nil
		},
		ForceStopFunc: func(context.Context, string) error {
			*order = append(*order, "forcestop")
			return nil
		},
		StateFunc: func(string) backend.VMState {
			if resumed {
				return backend.VMStateRunning
			}
			return backend.VMStatePaused
		},
	}
	return &mock.Backend{
		VMFunc:               func() backend.VMManager { return vm },
		EgressControllerFunc: func() backend.EgressController { return ec },
	}
}

// currentNamesInstance is testInstance with a per-user bridge, so recoverDaemons
// re-asserts egress instead of taking the legacy-names skip.
func currentNamesInstance() *config.Instance {
	inst := testInstance()
	inst.Bridge = config.GenerateBridgeName(os.Getuid(), inst.Name)
	return inst
}

// TestStartPausedVM_RestoresEgressBeforeResume: the guest must not execute
// before its egress enforcement is re-asserted, so the re-assert runs while the
// VM is still paused, and no force-stop happens on the happy path.
func TestStartPausedVM_RestoresEgressBeforeResume(t *testing.T) {
	swapResumeRecheckDelay(t)
	var order []string
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error {
		order = append(order, "egress")
		return nil
	})
	var reconciled []bool
	stubReconcile(t, &reconciled)

	be := pausedEgressBackend(&order)
	var buf bytes.Buffer
	if err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{}, true); err != nil {
		t.Fatalf("startPausedVM: %v", err)
	}
	if want := []string{"egress", "resume"}; !slices.Equal(order, want) {
		t.Errorf("lifecycle order = %v, want %v", order, want)
	}
}

// TestStartPausedVM_PreResumeFailureRetriesAfterResume: a backend that cannot
// (re)bind enforcement to a paused domain gets one retry on the running VM; a
// successful retry keeps the VM running.
func TestStartPausedVM_PreResumeFailureRetriesAfterResume(t *testing.T) {
	swapResumeRecheckDelay(t)
	var order []string
	calls := 0
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error {
		calls++
		order = append(order, "egress")
		if calls == 1 {
			return errors.New("cannot update device on a paused domain")
		}
		return nil
	})
	var reconciled []bool
	stubReconcile(t, &reconciled)

	be := pausedEgressBackend(&order)
	var buf bytes.Buffer
	if err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{}, true); err != nil {
		t.Fatalf("startPausedVM: %v", err)
	}
	if want := []string{"egress", "verify", "resume", "egress"}; !slices.Equal(order, want) {
		t.Errorf("lifecycle order = %v, want %v", order, want)
	}
	if len(reconciled) != 1 {
		t.Errorf("reconcile calls = %v, want exactly one", reconciled)
	}
}

// TestStartPausedVM_EgressFailureFailsClosed: when egress enforcement cannot be
// restored before or after resume, the VM is force-stopped — never left running
// unfiltered — and nothing is reconciled against it.
func TestStartPausedVM_EgressFailureFailsClosed(t *testing.T) {
	swapResumeRecheckDelay(t)
	var order []string
	applyErr := errors.New("boom: could not re-load egress rules")
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error {
		order = append(order, "egress")
		return applyErr
	})
	var reconciled []bool
	stubReconcile(t, &reconciled)

	be := pausedEgressBackend(&order)
	var buf bytes.Buffer
	err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{}, true)
	if !errors.Is(err, applyErr) {
		t.Fatalf("startPausedVM = %v, want the egress error", err)
	}
	if want := []string{"egress", "verify", "resume", "egress", "forcestop"}; !slices.Equal(order, want) {
		t.Errorf("lifecycle order = %v, want %v", order, want)
	}
	if len(reconciled) != 0 {
		t.Errorf("reconcile ran against a fail-closed VM: %v", reconciled)
	}
}

// TestStartPausedVM_UnverifiedEgressKeepsPaused: when the pre-resume restore
// fails and the host rules cannot be positively verified intact (negative,
// error, or a marker-only check such as macOS pf), the guest must stay paused:
// it may never run before its filtering is known to be in force.
func TestStartPausedVM_UnverifiedEgressKeepsPaused(t *testing.T) {
	swapResumeRecheckDelay(t)
	applyErr := errors.New("subnet already claimed by another anchor")
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error { return applyErr })
	var reconciled []bool
	stubReconcile(t, &reconciled)

	t.Run("verify reports not enforced", func(t *testing.T) {
		var order []string
		be := pausedEgressBackendVerified(&order, false)
		var buf bytes.Buffer
		err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{}, true)
		if !errors.Is(err, applyErr) {
			t.Fatalf("err = %v, want the restore error", err)
		}
		if slices.Contains(order, "resume") {
			t.Errorf("guest resumed without verified enforcement: %v", order)
		}
	})

	t.Run("verify errors", func(t *testing.T) {
		var order []string
		be := pausedEgressBackend(&order)
		be.EgressControllerFunc = func() backend.EgressController {
			return &mock.EgressController{VerifyEnforcedFunc: func(context.Context, *config.Instance) (bool, error) {
				return true, errors.New("helper unreachable")
			}}
		}
		var buf bytes.Buffer
		if err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{}, true); err == nil {
			t.Fatal("expected an error")
		}
		if slices.Contains(order, "resume") {
			t.Errorf("guest resumed despite a verify error: %v", order)
		}
	})

	t.Run("marker-only verification is not trusted", func(t *testing.T) {
		var order []string
		be := pausedEgressBackend(&order)
		be.EgressControllerFunc = func() backend.EgressController { return &markerOnlyEgress{} }
		var buf bytes.Buffer
		if err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{}, true); err == nil {
			t.Fatal("expected an error")
		}
		if slices.Contains(order, "resume") {
			t.Errorf("guest resumed on a non-authoritative check: %v", order)
		}
	})
	if len(reconciled) != 0 {
		t.Errorf("reconcile ran against a paused-on-failure VM: %v", reconciled)
	}
}

// markerOnlyEgress reports enforced but declares its check non-authoritative,
// like the macOS pf backends.
type markerOnlyEgress struct{ mock.EgressController }

func (*markerOnlyEgress) VerifyEnforced(context.Context, *config.Instance) (bool, error) {
	return true, nil
}
func (*markerOnlyEgress) EnforcementIsAuthoritative() bool { return false }

// TestStartPausedVM_RuntimeDirErrKeepsPaused: a runtime-dir failure can't be
// fixed by resuming, so the guest stays paused (no resume, no force-stop).
func TestStartPausedVM_RuntimeDirErrKeepsPaused(t *testing.T) {
	swapResumeRecheckDelay(t)
	var order []string
	stubDaemonStarts(t, func(io.Writer, string, backend.Backend, bool) error { return nil })
	be := pausedEgressBackend(&order)
	rdErr := errors.New("no private runtime directory")
	var buf bytes.Buffer
	err := startPausedVM(context.Background(), &buf, &buf, be, "fcvm", currentNamesInstance(), &config.Paths{RuntimeDirErr: rdErr}, true)
	if !errors.Is(err, rdErr) {
		t.Fatalf("startPausedVM = %v, want the runtime-dir error", err)
	}
	if len(order) != 0 {
		t.Errorf("VM was touched despite a runtime-dir failure: %v", order)
	}
}

func TestResumePausedVM_ResumeErrorGetsHint(t *testing.T) {
	swapResumeRecheckDelay(t)

	resumeErr := errors.New("cannot allocate memory")
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error { return resumeErr },
	}
	be := &mock.Backend{VMFunc: func() backend.VMManager { return vm }}

	var buf bytes.Buffer
	err := resumePausedVM(context.Background(), &buf, be, "fcvm")
	if !errors.Is(err, resumeErr) {
		t.Fatalf("expected error wrapping the resume failure, got %v", err)
	}
	hint, ok := errors.AsType[*cmdutil.ErrHint](err)
	if !ok {
		t.Fatalf("expected an ErrHint, got %T: %v", err, err)
	}
	if !strings.Contains(hint.Hint, "disk space") {
		t.Errorf("hint should mention disk space: %q", hint.Hint)
	}
}

func TestResumePausedVM_DiedAfterResumeErrors(t *testing.T) {
	swapResumeRecheckDelay(t)

	// Resume is accepted but the VM exits right after (pending I/O error
	// proved fatal). Success must not be reported.
	resumed := false
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			resumed = true
			return nil
		},
		StateFunc: func(name string) backend.VMState {
			if resumed {
				return backend.VMStateCrashed
			}
			return backend.VMStatePaused
		},
	}
	be := &mock.Backend{VMFunc: func() backend.VMManager { return vm }}

	var buf bytes.Buffer
	err := resumePausedVM(context.Background(), &buf, be, "fcvm")
	if _, ok := errors.AsType[*cmdutil.ErrHint](err); !ok {
		t.Fatalf("expected an ErrHint when the VM dies after resume, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "exited immediately") {
		t.Errorf("error should report the post-resume exit: %v", err)
	}
}

func TestResumePausedVM_ImmediateRepauseGetsHint(t *testing.T) {
	swapResumeRecheckDelay(t)

	// Resume "succeeds" but the VM pauses right back (disk still full).
	vm := &mock.VMManager{
		StateFunc: func(name string) backend.VMState { return backend.VMStatePaused },
	}
	be := &mock.Backend{VMFunc: func() backend.VMManager { return vm }}

	var buf bytes.Buffer
	err := resumePausedVM(context.Background(), &buf, be, "fcvm")
	if _, ok := errors.AsType[*cmdutil.ErrHint](err); !ok {
		t.Fatalf("expected an ErrHint on immediate re-pause, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "paused again") {
		t.Errorf("error should report the re-pause: %v", err)
	}
}
