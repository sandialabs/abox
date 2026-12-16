package add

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

const testBackend = "snapaddmock"

// setupSnapshotInstance saves an instance recorded against a registered mock
// backend whose VM reports the given state, and returns a factory plus a
// pointer that records whether a snapshot was created.
func setupSnapshotInstance(t *testing.T, state backend.VMState, running bool) (*factory.Factory, *bool) {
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

	created := new(bool)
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
				CreateFunc: func(context.Context, string, string, string) error {
					*created = true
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
	return f, created
}

// TestRunCreate_RequiresHaltedVM: a snapshot is only taken of a VM positively
// known to be halted. Paused, in-shutdown, running and — critically — unknown
// states (libvirt pmsuspended, failed state query) are refused without touching
// the disk.
func TestRunCreate_RequiresHaltedVM(t *testing.T) {
	tests := []struct {
		name    string
		state   backend.VMState
		running bool
		wantErr string
	}{
		{"stopped", backend.VMStateStopped, false, ""},
		{"crashed", backend.VMStateCrashed, false, ""},
		{"running", backend.VMStateRunning, true, "running"},
		{"paused", backend.VMStatePaused, false, "paused"},
		{"shutdown", backend.VMStateShutdown, false, "shutting down"},
		{"unknown", backend.VMStateUnknown, false, "unknown state"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, created := setupSnapshotInstance(t, tt.state, tt.running)
			err := runCreate(context.Background(), f, "dev", "snap1")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("runCreate: %v", err)
				}
				if !*created {
					t.Error("snapshot was not created for a halted VM")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("runCreate error = %v, want substring %q", err, tt.wantErr)
			}
			if *created {
				t.Error("snapshot was created despite the VM not being halted")
			}
		})
	}
}
