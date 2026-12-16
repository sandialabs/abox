package instance

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/backend/mock"
	"github.com/sandialabs/abox/internal/config"
)

func TestApplyFiltered_InstanceNotFound(t *testing.T) {
	// ApplyFiltered should return an error for a non-existent instance
	be := &mock.Backend{}
	err := ApplyFiltered(io.Discard, "nonexistent-instance-12345", be, false)
	if err == nil {
		t.Error("ApplyFiltered() expected error for non-existent instance, got nil")
	}
}

// saveRunningInstance writes a minimal valid instance to an isolated data dir and
// returns a mock backend whose VM reports it running, so ApplyFiltered gets past
// LoadRunning. ec is wired as the backend's EgressController.
func saveRunningInstance(t *testing.T, name string, ec backend.EgressController) backend.Backend {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	inst := &config.Instance{
		Version:   config.CurrentInstanceVersion,
		Name:      name,
		Base:      "ubuntu-24.04",
		CPUs:      2,
		Memory:    2048,
		Subnet:    "10.10.10.0/24",
		Gateway:   "10.10.10.1",
		Bridge:    config.GenerateBridgeName(os.Getuid(), name),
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

	return &mock.Backend{
		VMFunc: func() backend.VMManager {
			return &mock.VMManager{IsRunningFunc: func(string) bool { return true }}
		},
		EgressControllerFunc: func() backend.EgressController { return ec },
	}
}

// TestApplyFiltered_DefinesBeforeApply verifies both halves of enforcement are
// asserted in order: Define (installs the nwfilter + host iptables rules) must
// run before Apply (binds the nwfilter to the live interface). Reversing them
// would bind a filter that references rules not yet installed.
func TestApplyFiltered_DefinesBeforeApply(t *testing.T) {
	var order []string
	ec := &mock.EgressController{
		DefineFunc: func(context.Context, *config.Instance, backend.EgressPolicy) error {
			order = append(order, "define")
			return nil
		},
		ApplyFunc: func(context.Context, *config.Instance) error {
			order = append(order, "apply")
			return nil
		},
	}
	be := saveRunningInstance(t, "dev", ec)

	if err := ApplyFiltered(io.Discard, "dev", be, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(order) != 2 || order[0] != "define" || order[1] != "apply" {
		t.Errorf("expected Define before Apply, got call order: %v", order)
	}
}

// TestApplyFiltered_NoRollbackOnApplyError verifies that a failed Apply does NOT
// remove the egress policy: ApplyFiltered only runs against an already-active VM,
// so the rules in force are what keep it filtered, and removing them would fail
// open. The original Apply error is surfaced.
func TestApplyFiltered_NoRollbackOnApplyError(t *testing.T) {
	applyErr := errors.New("boom: apply failed")
	var removeCalled bool
	ec := &mock.EgressController{
		DefineFunc: func(context.Context, *config.Instance, backend.EgressPolicy) error { return nil },
		ApplyFunc:  func(context.Context, *config.Instance) error { return applyErr },
		RemoveFunc: func(context.Context, *config.Instance) error {
			removeCalled = true
			return nil
		},
	}
	be := saveRunningInstance(t, "dev", ec)

	err := ApplyFiltered(io.Discard, "dev", be, true)
	if !errors.Is(err, applyErr) {
		t.Errorf("expected the original Apply error to be surfaced, got: %v", err)
	}
	if removeCalled {
		t.Error("Remove must not be called on an active VM: it would flush working enforcement")
	}
}

// TestApplyFiltered_StateGate verifies ApplyFiltered accepts running and paused
// VMs (start re-asserts enforcement before resuming a paused guest) and refuses
// every other state without touching egress.
func TestApplyFiltered_StateGate(t *testing.T) {
	tests := []struct {
		state   backend.VMState
		running bool
		wantErr bool
	}{
		{backend.VMStateRunning, true, false},
		{backend.VMStatePaused, false, false},
		{backend.VMStateStopped, false, true},
		{backend.VMStateShutdown, false, true},
		{backend.VMStateUnknown, false, true},
	}
	for _, tt := range tests {
		t.Run(string(tt.state), func(t *testing.T) {
			var defined bool
			ec := &mock.EgressController{
				DefineFunc: func(context.Context, *config.Instance, backend.EgressPolicy) error {
					defined = true
					return nil
				},
				ApplyFunc: func(context.Context, *config.Instance) error { return nil },
			}
			saved := saveRunningInstance(t, "dev", ec)
			be := saved.(*mock.Backend)
			be.VMFunc = func() backend.VMManager {
				return &mock.VMManager{
					StateFunc:     func(string) backend.VMState { return tt.state },
					IsRunningFunc: func(string) bool { return tt.running },
				}
			}
			err := ApplyFiltered(io.Discard, "dev", be, true)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ApplyFiltered() error = %v, wantErr %v", err, tt.wantErr)
			}
			if defined == tt.wantErr {
				t.Errorf("Define called = %v, want %v", defined, !tt.wantErr)
			}
		})
	}
}
