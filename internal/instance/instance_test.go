package instance

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/backend/mock"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
)

// seedInstance writes a minimal valid instance named "dev" to an isolated
// data dir so LoadRequired/LoadRunning can find it.
func seedInstance(t *testing.T) {
	t.Helper()
	seedInstanceWithBridge(t, config.GenerateBridgeName(os.Getuid(), "dev"))
}

// seedInstanceWithBridge is seedInstance with an explicit recorded bridge, so
// tests can seed a pre-v0.11 (name-only bridge) libvirt instance.
func seedInstanceWithBridge(t *testing.T, bridge string) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	const name = "dev"
	inst := &config.Instance{
		Version:   config.CurrentInstanceVersion,
		Name:      name,
		Base:      "ubuntu-24.04",
		CPUs:      2,
		Memory:    2048,
		Subnet:    "10.10.10.0/24",
		Gateway:   "10.10.10.1",
		Backend:   "libvirt",
		Bridge:    bridge,
		IPAddress: "10.10.10.50",
		Disk:      "20G",
	}
	paths, err := config.GetPaths(name)
	if err != nil {
		t.Fatalf("GetPaths: %v", err)
	}
	if err := config.EnsureDirs(paths); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := config.Save(inst, paths); err != nil {
		t.Fatalf("Save: %v", err)
	}
}

func TestLoadRunning_Running(t *testing.T) {
	seedInstance(t)
	vm := &mock.VMManager{
		IsRunningFunc: func(string) bool { return true },
		StateFunc:     func(string) backend.VMState { return backend.VMStateRunning },
	}
	if _, _, err := LoadRunning("dev", vm); err != nil {
		t.Fatalf("LoadRunning on a running VM: %v", err)
	}
}

func TestLoadRunning_Stopped(t *testing.T) {
	seedInstance(t)
	vm := &mock.VMManager{
		IsRunningFunc: func(string) bool { return false },
		StateFunc:     func(string) backend.VMState { return backend.VMStateStopped },
	}
	_, _, err := LoadRunning("dev", vm)
	if err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("expected a not-running error, got %v", err)
	}
}

func TestLoadRunning_StoppedButProcessLingers(t *testing.T) {
	seedInstance(t)
	// vfkit teardown: REST already reports stopped while the process lingers.
	// A definite non-running state must win over PID liveness.
	vm := &mock.VMManager{
		IsRunningFunc: func(string) bool { return true },
		StateFunc:     func(string) backend.VMState { return backend.VMStateStopped },
	}
	_, _, err := LoadRunning("dev", vm)
	if err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("expected a not-running error, got %v", err)
	}
}

func TestLoadRunning_PausedGetsHint(t *testing.T) {
	seedInstance(t)
	// IsRunning true mirrors vfkit, where PID liveness holds while paused;
	// the State check must still catch it.
	vm := &mock.VMManager{
		IsRunningFunc: func(string) bool { return true },
		StateFunc:     func(string) backend.VMState { return backend.VMStatePaused },
	}
	_, _, err := LoadRunning("dev", vm)
	if err == nil || !strings.Contains(err.Error(), "paused") {
		t.Fatalf("expected a paused error, got %v", err)
	}
	hint, ok := errors.AsType[*errhint.ErrHint](err)
	if !ok {
		t.Fatalf("expected an ErrHint, got %T: %v", err, err)
	}
	if !strings.Contains(hint.Hint, "abox start dev") {
		t.Errorf("hint should suggest abox start: %q", hint.Hint)
	}
}

func TestEnsureStopped(t *testing.T) {
	tests := []struct {
		name      string
		isRunning bool
		state     backend.VMState
		wantErr   string // substring, "" for nil
	}{
		{"stopped", false, backend.VMStateStopped, ""},
		{"running", true, backend.VMStateRunning, "running"},
		// libvirt: paused is IsRunning-false — must still be blocked.
		{"paused libvirt", false, backend.VMStatePaused, "paused"},
		// vfkit: paused is IsRunning-true — must report paused, not running.
		{"paused vfkit", true, backend.VMStatePaused, "paused"},
		// vfkit alive with unready REST API: State weaker than IsRunning.
		{"running state unknown", true, backend.VMStateUnknown, "running"},
		// libvirt "in shutdown": QEMU still alive and holding the disk.
		{"mid shutdown", false, backend.VMStateShutdown, "shutting down"},
		{"crashed", false, backend.VMStateCrashed, ""},
		// libvirt pmsuspended / idle / a failed domstate all map to Unknown
		// with IsRunning false: QEMU may still hold the disk, so fail closed.
		{"unknown not running", false, backend.VMStateUnknown, "unknown state"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vm := &mock.VMManager{
				IsRunningFunc: func(string) bool { return tt.isRunning },
				StateFunc:     func(string) backend.VMState { return tt.state },
			}
			err := EnsureStopped(vm, "dev")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("EnsureStopped on a stopped VM: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("EnsureStopped error = %v, want substring %q", err, tt.wantErr)
			}
			if _, ok := errors.AsType[*errhint.ErrHint](err); !ok {
				t.Errorf("expected an ErrHint, got %T", err)
			}
		})
	}
}

// pauseReasoningVM wraps the mock with a backend.PauseReasoner implementation.
type pauseReasoningVM struct {
	*mock.VMManager
	reason string
}

func (p pauseReasoningVM) PauseReason(string) string { return p.reason }

func TestPauseDetail(t *testing.T) {
	tests := []struct {
		name string
		vm   backend.VMManager
		want string
	}{
		{
			"no reasoner",
			&mock.VMManager{},
			"paused",
		},
		{
			"empty reason",
			pauseReasoningVM{VMManager: &mock.VMManager{}},
			"paused",
		},
		{
			"io error gets disk-full note",
			pauseReasoningVM{VMManager: &mock.VMManager{}, reason: "I/O error"},
			"paused (I/O error — the host disk may be full)",
		},
		{
			"other reason verbatim",
			pauseReasoningVM{VMManager: &mock.VMManager{}, reason: "user"},
			"paused (user)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PauseDetail(tt.vm, "dev"); got != tt.want {
				t.Errorf("PauseDetail = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadRequired_RefusesPreV011(t *testing.T) {
	seedInstanceWithBridge(t, config.LegacyBridgeName("dev"))

	_, _, err := LoadRequired("dev")
	var hint *errhint.ErrHint
	if !errors.As(err, &hint) {
		t.Fatalf("LoadRequired error = %v, want an ErrHint", err)
	}
	for _, want := range []string{"abox export dev", "abox remove dev", "virsh -c qemu:///system shutdown abox-dev"} {
		if !strings.Contains(hint.Hint, want) {
			t.Errorf("hint %q lacks %q", hint.Hint, want)
		}
	}

	// LoadAny (salvage and read-only commands) still loads it.
	if _, _, err := LoadAny("dev"); err != nil {
		t.Fatalf("LoadAny: %v", err)
	}
}

func TestLoadRequired_RefusesForeignNames(t *testing.T) {
	seedInstanceWithBridge(t, config.GenerateBridgeName(os.Getuid()+1, "dev"))

	if _, _, err := LoadRequired("dev"); err == nil || !strings.Contains(err.Error(), "do not belong to the current user") {
		t.Fatalf("LoadRequired error = %v, want foreign-names refusal", err)
	}
}

func TestLoadRequired_CurrentNames(t *testing.T) {
	seedInstance(t)
	if _, _, err := LoadRequired("dev"); err != nil {
		t.Fatalf("LoadRequired: %v", err)
	}
}
