package stop

import (
	"bytes"
	"context"
	"errors"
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

func TestNewCmdStop_FlagParsing(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdStop(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"--force", "myvm"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	if !gotOpts.Force {
		t.Error("expected Force to be true")
	}
	if len(gotOpts.Names) != 1 || gotOpts.Names[0] != "myvm" {
		t.Errorf("Names = %v, want [myvm]", gotOpts.Names)
	}
}

func TestNewCmdStop_RequiresName(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	cmd := NewCmdStop(f, func(o *Options) error {
		t.Fatal("runF should not be called")
		return nil
	})
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when no name provided")
	}
}

func TestNewCmdStop_MultipleNames(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdStop(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"vm1", "vm2", "vm3"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(gotOpts.Names) != 3 {
		t.Errorf("Names = %v, want 3 names", gotOpts.Names)
	}
}

// stopRecord captures what runStop's not-running path did.
type stopRecord struct {
	egressRemoved bool
	forceStopped  bool
	stopped       []string // daemons stopped: "monitor", "http", "dns"
	out           *bytes.Buffer

	factory                *factory.Factory // set by setupStoppedInstance
	daemonsStoppedAtRemove int              // len(stopped) when egress Remove ran
	nonInteractiveAtRemove bool             // factory privilege mode when egress Remove ran
}

// setupStoppedInstance saves an instance backed by a registered mock backend
// whose VM is not running and reports the given state, under an isolated data
// dir, and stubs the daemon stop seams to record into rec.
func setupStoppedInstance(t *testing.T, state backend.VMState, rec *stopRecord) *Options {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	be := &mock.Backend{
		NameFunc: func() string { return "mock" },
		VMFunc: func() backend.VMManager {
			return &mock.VMManager{
				IsRunningFunc: func(string) bool { return false },
				StateFunc:     func(string) backend.VMState { return state },
				ForceStopFunc: func(context.Context, string) error {
					rec.forceStopped = true
					return nil
				},
			}
		},
		EgressControllerFunc: func() backend.EgressController {
			return &mock.EgressController{RemoveFunc: func(context.Context, *config.Instance) error {
				rec.egressRemoved = true
				rec.daemonsStoppedAtRemove = len(rec.stopped)
				rec.nonInteractiveAtRemove = rec.factory.NonInteractivePrivilege()
				return nil
			}}
		},
	}
	backend.ResetForTesting()
	t.Cleanup(backend.ResetForTesting)
	backend.Register("mock", 10, func() backend.Backend { return be })
	t.Setenv(factory.EnvBackend, "mock")

	origMon, origHTTP, origDNS := stopMonitorFn, stopHTTPFn, stopDNSFn
	t.Cleanup(func() { stopMonitorFn, stopHTTPFn, stopDNSFn = origMon, origHTTP, origDNS })
	stopMonitorFn = func(string) { rec.stopped = append(rec.stopped, "monitor") }
	stopHTTPFn = func(string) { rec.stopped = append(rec.stopped, "http") }
	stopDNSFn = func(string) { rec.stopped = append(rec.stopped, "dns") }

	inst := &config.Instance{
		Version: config.CurrentInstanceVersion, Name: "stoppy", Backend: "mock",
		CPUs: 2, Memory: 4096, Base: "ubuntu-24.04", Disk: "20G",
		Subnet: "10.10.10.0/24", Gateway: "10.10.10.1", IPAddress: "10.10.10.10",
		Bridge: "mock-stoppy", MACAddress: "52:54:00:aa:bb:cc",
		DNS: config.DNSConfig{Upstream: config.DefaultUpstream},
	}
	paths, err := config.GetPaths(inst.Name)
	if err != nil {
		t.Fatalf("GetPaths: %v", err)
	}
	if err := os.MkdirAll(paths.Instance, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := config.Save(inst, paths); err != nil {
		t.Fatalf("Save: %v", err)
	}

	f := factory.New()
	f.IO, _, rec.out, _ = iostreams.Test()
	f.ColorScheme = cmdutil.NewColorScheme(false)
	rec.factory = f
	return &Options{Factory: f}
}

func stubDaemonAlive(t *testing.T, alive bool) {
	t.Helper()
	orig := daemonAliveFn
	daemonAliveFn = func(string) bool { return alive }
	t.Cleanup(func() { daemonAliveFn = orig })
}

// TestRunStop_ReapsLeftoverDaemonsWhenShutOff: a failed start leaves daemons
// behind a shut-off VM; `abox stop` must stop all of them (monitor included,
// even with monitoring disabled) but never remove egress enforcement, which
// would fail open if the backend's "stopped" were wrong.
func TestRunStop_ReapsLeftoverDaemonsWhenShutOff(t *testing.T) {
	var rec stopRecord
	opts := setupStoppedInstance(t, backend.VMStateStopped, &rec)
	stubDaemonAlive(t, true)

	if err := runStop(context.Background(), opts, "stoppy"); err != nil {
		t.Fatalf("runStop: %v", err)
	}
	if got := strings.Join(rec.stopped, ","); got != "monitor,http,dns" {
		t.Errorf("stopped daemons = %q, want monitor,http,dns", got)
	}
	if rec.egressRemoved {
		t.Error("egress rules removed on the leftover-daemon path; must never happen")
	}
}

// TestRunStop_CrashedCleansUp: a crashed VM's process is positively gone, so
// stop must clear the backend leftovers (ForceStop) and do the full teardown,
// egress rules included, instead of exiting early with "not running".
func TestRunStop_CrashedCleansUp(t *testing.T) {
	var rec stopRecord
	opts := setupStoppedInstance(t, backend.VMStateCrashed, &rec)

	if err := runStop(context.Background(), opts, "stoppy"); err != nil {
		t.Fatalf("runStop: %v", err)
	}
	if !rec.forceStopped {
		t.Error("ForceStop not called to clear crashed-VM leftovers")
	}
	if !rec.egressRemoved {
		t.Error("egress rules not removed for a crashed VM")
	}
	if got := strings.Join(rec.stopped, ","); got != "http,dns" {
		t.Errorf("stopped daemons = %q, want http,dns", got)
	}
	if out := rec.out.String(); !strings.Contains(out, "cleaned up") {
		t.Errorf("output missing cleanup notice: %q", out)
	}
}

// TestRunStop_DaemonsStoppedBeforeEgressRemoval: the filter daemons are reaped
// before the (privileged, possibly prompting) egress teardown, so interrupting
// that teardown cannot leave the filters running.
func TestRunStop_DaemonsStoppedBeforeEgressRemoval(t *testing.T) {
	var rec stopRecord
	opts := setupStoppedInstance(t, backend.VMStateCrashed, &rec)

	if err := runStop(context.Background(), opts, "stoppy"); err != nil {
		t.Fatalf("runStop: %v", err)
	}
	if !rec.egressRemoved {
		t.Fatal("egress rules not removed")
	}
	if rec.daemonsStoppedAtRemove != 2 {
		t.Errorf("daemons stopped before egress removal = %d, want 2 (http, dns)", rec.daemonsStoppedAtRemove)
	}
}

// TestRunStop_ScopesNonInteractivePrivilege: stop disables interactive
// escalation for its egress teardown on a non-TTY, but must restore the
// factory's previous mode afterwards. Otherwise restart (stop then start on one
// Factory) fails start with ErrInteractivePrivilegeRequired.
func TestRunStop_ScopesNonInteractivePrivilege(t *testing.T) {
	for _, before := range []bool{false, true} {
		var rec stopRecord
		opts := setupStoppedInstance(t, backend.VMStateCrashed, &rec)
		opts.Factory.SetNonInteractivePrivilege(before)

		if err := runStop(context.Background(), opts, "stoppy"); err != nil {
			t.Fatalf("runStop: %v", err)
		}
		if !rec.nonInteractiveAtRemove {
			t.Errorf("before=%v: egress teardown ran with interactive escalation on a non-TTY", before)
		}
		if got := opts.Factory.NonInteractivePrivilege(); got != before {
			t.Errorf("before=%v: privilege mode after stop = %v, want restored to %v", before, got, before)
		}
	}
}

// TestRunStop_LeavesNonStoppedVMAlone: an unreadable VM may still be running,
// so its daemons must not be stopped even if IsRunning is false. (A paused VM
// is Active and goes through the resume-then-shutdown path instead.)
func TestRunStop_LeavesNonStoppedVMAlone(t *testing.T) {
	for _, state := range []backend.VMState{backend.VMStateUnknown} {
		t.Run(string(state), func(t *testing.T) {
			var rec stopRecord
			opts := setupStoppedInstance(t, state, &rec)
			stubDaemonAlive(t, true)

			if err := runStop(context.Background(), opts, "stoppy"); err != nil {
				t.Fatalf("runStop: %v", err)
			}
			if len(rec.stopped) > 0 || rec.egressRemoved {
				t.Errorf("%s VM: stopped=%v egressRemoved=%v, want nothing", state, rec.stopped, rec.egressRemoved)
			}
		})
	}
}

// swapStopPollInterval zeroes the graceful-shutdown poll delay for tests.
func swapStopPollInterval(t *testing.T) {
	t.Helper()
	prev := stopPollInterval
	stopPollInterval = 0
	t.Cleanup(func() { stopPollInterval = prev })
}

func recordingBackend(vm *mock.VMManager) *mock.Backend {
	return &mock.Backend{VMFunc: func() backend.VMManager { return vm }}
}

func TestGracefulStop_PausedResumesFirst(t *testing.T) {
	swapStopPollInterval(t)

	var calls []string
	resumed := false
	stopped := false
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "resume")
			resumed = true
			return nil
		},
		StopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "stop")
			stopped = true
			return nil
		},
		ForceStopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "forcestop")
			return nil
		},
		StateFunc: func(name string) backend.VMState {
			switch {
			case stopped:
				return backend.VMStateStopped
			case resumed:
				return backend.VMStateRunning
			default:
				return backend.VMStatePaused
			}
		},
	}

	var buf bytes.Buffer
	if err := gracefulStop(context.Background(), &buf, recordingBackend(vm), "dev", true); err != nil {
		t.Fatalf("gracefulStop: %v", err)
	}
	want := []string{"resume", "stop"}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
	if !strings.Contains(buf.String(), "resuming for graceful shutdown") {
		t.Errorf("output missing resume notice: %q", buf.String())
	}
}

func TestGracefulStop_ResumeFailsForceStops(t *testing.T) {
	swapStopPollInterval(t)

	var calls []string
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "resume")
			return errors.New("disk still full")
		},
		StopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "stop")
			return nil
		},
		ForceStopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "forcestop")
			return nil
		},
		// Still paused after the failed resume — graceful is impossible.
		StateFunc: func(name string) backend.VMState { return backend.VMStatePaused },
	}

	var buf bytes.Buffer
	if err := gracefulStop(context.Background(), &buf, recordingBackend(vm), "dev", true); err != nil {
		t.Fatalf("gracefulStop: %v", err)
	}
	want := []string{"resume", "forcestop"}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v (graceful Stop must be skipped when resume fails)", calls, want)
	}
}

func TestGracefulStop_ResumeFailsButUnpausedContinuesGraceful(t *testing.T) {
	swapStopPollInterval(t)

	// Race: something else resumed the VM between the caller's paused snapshot
	// and our Resume call. Resume errors, but the guest is healthy — it must
	// get a graceful shutdown, not a hard kill.
	var calls []string
	stopped := false
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "resume")
			return errors.New("domain is not paused")
		},
		StopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "stop")
			stopped = true
			return nil
		},
		ForceStopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "forcestop")
			return nil
		},
		StateFunc: func(name string) backend.VMState {
			if stopped {
				return backend.VMStateStopped
			}
			return backend.VMStateRunning
		},
	}

	var buf bytes.Buffer
	if err := gracefulStop(context.Background(), &buf, recordingBackend(vm), "dev", true); err != nil {
		t.Fatalf("gracefulStop: %v", err)
	}
	want := []string{"resume", "stop"}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v (a no-longer-paused VM must not be force-stopped)", calls, want)
	}
}

func TestGracefulStop_RepauseMidShutdownForceStops(t *testing.T) {
	swapStopPollInterval(t)

	forceStopped := false
	vm := &mock.VMManager{
		ForceStopFunc: func(ctx context.Context, name string) error {
			forceStopped = true
			return nil
		},
		// The guest re-paused mid-shutdown and never halts on its own.
		StateFunc: func(name string) backend.VMState { return backend.VMStatePaused },
	}

	var buf bytes.Buffer
	if err := gracefulStop(context.Background(), &buf, recordingBackend(vm), "dev", false); err != nil {
		t.Fatalf("gracefulStop: %v", err)
	}
	if !forceStopped {
		t.Error("a VM stuck in paused must be force-stopped, not reported as stopped")
	}
}

func TestGracefulStop_DiedAfterResumeStillSucceeds(t *testing.T) {
	swapStopPollInterval(t)

	// The guest exits immediately after resume (fatal pending I/O error):
	// Stop() errors on the now-halted VM, but the stop must succeed so the
	// caller proceeds to daemon/egress cleanup.
	var calls []string
	resumed := false
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "resume")
			resumed = true
			return nil
		},
		StopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "stop")
			return errors.New("domain is not running")
		},
		ForceStopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "forcestop")
			return nil
		},
		StateFunc: func(name string) backend.VMState {
			if resumed {
				return backend.VMStateStopped
			}
			return backend.VMStatePaused
		},
	}

	var buf bytes.Buffer
	if err := gracefulStop(context.Background(), &buf, recordingBackend(vm), "dev", true); err != nil {
		t.Fatalf("gracefulStop must tolerate a VM that halted before Stop: %v", err)
	}
	want := []string{"resume", "stop"}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

func TestStopVM_ForcePausedSkipsResume(t *testing.T) {
	var calls []string
	vm := &mock.VMManager{
		ResumeFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "resume")
			return nil
		},
		ForceStopFunc: func(ctx context.Context, name string) error {
			calls = append(calls, "forcestop")
			return nil
		},
	}

	var buf bytes.Buffer
	if err := stopVM(context.Background(), &buf, recordingBackend(vm), "dev", true, true); err != nil {
		t.Fatalf("stopVM: %v", err)
	}
	want := []string{"forcestop"}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v (--force must not resume first)", calls, want)
	}
}
