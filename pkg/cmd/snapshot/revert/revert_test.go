package revert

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

const testBackend = "snaprevertmock"

// setupRevertInstance saves an instance recorded against a registered mock
// backend whose VM reports the given state and has snapshot "snap1", and
// returns revert options plus a pointer recording whether a revert happened.
func setupRevertInstance(t *testing.T, state backend.VMState, running bool) (*Options, *bool) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	inst := &config.Instance{
		Version:   config.CurrentInstanceVersion,
		Name:      "dev",
		Backend:   testBackend,
		Base:      "ubuntu-24.04",
		CPUs:      2,
		Memory:    2048,
		Subnet:    "10.10.10.0/24",
		Gateway:   "10.10.10.1",
		Bridge:    config.GenerateBridgeName(os.Getuid(), "dev"),
		IPAddress: "10.10.10.50",
		Disk:      "20G",
	}
	paths, err := config.GetPaths("dev")
	if err != nil {
		t.Fatalf("GetPaths: %v", err)
	}
	if err := config.EnsureDirs(paths); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := config.Save(inst, paths); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reverted := new(bool)
	be := &mock.Backend{
		NameFunc: func() string { return testBackend },
		VMFunc: func() backend.VMManager {
			return &mock.VMManager{
				ExistsFunc:    func(string) bool { return true },
				StateFunc:     func(string) backend.VMState { return state },
				IsRunningFunc: func(string) bool { return running },
			}
		},
		SnapshotFunc: func() backend.SnapshotManager {
			return &mock.SnapshotManager{
				ExistsFunc: func(string, string) bool { return true },
				RevertFunc: func(context.Context, string, string) error {
					*reverted = true
					return nil
				},
			}
		},
	}
	backend.ResetForTesting()
	t.Cleanup(backend.ResetForTesting)
	backend.Register(testBackend, 10, func() backend.Backend { return be })

	f := factory.New()
	ios, _, _, _ := iostreams.Test()
	f.IO = ios
	f.ColorScheme = cmdutil.NewColorScheme(false)
	return &Options{Factory: f, Force: true}, reverted
}

// TestRunRevert_RequiresHaltedVM: reverting under an active domain would
// clobber its disk, so only a positively halted VM may be reverted. Unknown
// states (libvirt pmsuspended, failed state query) are refused too.
func TestRunRevert_RequiresHaltedVM(t *testing.T) {
	tests := []struct {
		name    string
		state   backend.VMState
		running bool
		wantErr string
	}{
		{"stopped", backend.VMStateStopped, false, ""},
		{"running", backend.VMStateRunning, true, "running"},
		{"paused", backend.VMStatePaused, false, "paused"},
		{"shutdown", backend.VMStateShutdown, false, "shutting down"},
		{"unknown", backend.VMStateUnknown, false, "unknown state"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, reverted := setupRevertInstance(t, tt.state, tt.running)
			err := runRevert(context.Background(), opts, "dev", "snap1")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("runRevert: %v", err)
				}
				if !*reverted {
					t.Error("revert did not happen for a halted VM")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("runRevert error = %v, want substring %q", err, tt.wantErr)
			}
			if *reverted {
				t.Error("revert happened despite the VM not being halted")
			}
		})
	}
}
