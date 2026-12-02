package stop

import (
	"context"
	"os"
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
	stopped       []string // daemons stopped: "monitor", "http", "dns"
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
			}
		},
		EgressControllerFunc: func() backend.EgressController {
			return &mock.EgressController{RemoveFunc: func(context.Context, *config.Instance) error {
				rec.egressRemoved = true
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
	f.IO, _, _, _ = iostreams.Test()
	f.ColorScheme = cmdutil.NewColorScheme(false)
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

// TestRunStop_LeavesNonStoppedVMAlone: a paused (or unreadable) VM may resume,
// so its daemons must not be stopped even if IsRunning is false.
func TestRunStop_LeavesNonStoppedVMAlone(t *testing.T) {
	for _, state := range []backend.VMState{backend.VMStatePaused, backend.VMStateUnknown} {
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
