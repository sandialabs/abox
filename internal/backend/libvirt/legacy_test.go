//go:build linux

package libvirt

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
	"github.com/sandialabs/abox/internal/virsh"
)

// preV011Instance returns a saved pre-v0.11 instance (name-only bridge).
func preV011Instance(t *testing.T) (*config.Instance, *config.Paths) {
	t.Helper()
	paths := testPaths(t)
	inst := fullInstance()
	inst.Backend = Name
	inst.Bridge = config.LegacyBridgeName(inst.Name)
	if err := config.EnsureDirs(paths); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := config.Save(inst, paths); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return inst, paths
}

// legacyDomainMock scripts virsh for one old-named domain abox-<name>: whether
// it is defined, which disk it uses, and its domstate.
func legacyDomainMock(t *testing.T, defined bool, disk, state string) *virsh.MockCommander {
	t.Helper()
	return installMock(t, func(_ string, args ...string) (string, error) {
		if len(args) < 3 {
			return "", nil
		}
		switch args[2] {
		case "list":
			if defined {
				return "abox-dev\n", nil
			}
			return "", nil
		case "dumpxml":
			return fmt.Sprintf("<domain><name>abox-dev</name><devices><disk type='file' device='disk'><source file='%s'/></disk></devices></domain>", disk), nil
		case "domstate":
			return state + "\n", nil
		}
		return "", nil
	}, nil)
}

func TestEnsureLegacyHalted(t *testing.T) {
	tests := []struct {
		name    string
		defined bool
		foreign bool
		state   string
		wantErr bool
	}{
		{"absent", false, false, "", false},
		{"shut off", true, false, "shut off", false},
		{"crashed", true, false, "crashed", false},
		{"running", true, false, "running", true},
		{"paused", true, false, "paused", true},
		{"in shutdown", true, false, "in shutdown", true},
		{"another user's running domain", true, true, "running", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst, paths := preV011Instance(t)
			disk := paths.Disk
			if tt.foreign {
				disk = "/home/someone-else/disk.qcow2"
			}
			legacyDomainMock(t, tt.defined, disk, tt.state)

			err := New().(*Backend).EnsureLegacyHalted(inst, paths)
			if (err != nil) != tt.wantErr {
				t.Fatalf("EnsureLegacyHalted() error = %v, wantErr %v", err, tt.wantErr)
			}
			var hint *errhint.ErrHint
			if tt.wantErr && (!errors.As(err, &hint) || !strings.Contains(hint.Hint, "virsh -c qemu:///system shutdown abox-dev")) {
				t.Errorf("error %v should carry the virsh shutdown hint", err)
			}
		})
	}
}

func TestRemoveLegacyDomain(t *testing.T) {
	t.Run("owned domain is undefined, storage kept", func(t *testing.T) {
		inst, paths := preV011Instance(t)
		mock := legacyDomainMock(t, true, paths.Disk, "shut off")
		removed, err := New().(*Backend).RemoveLegacyDomain(inst, paths)
		if err != nil || !removed {
			t.Fatalf("RemoveLegacyDomain = %v, %v; want removed", removed, err)
		}
		call := findCall(mock.Calls, "undefine")
		if call == nil {
			t.Fatalf("no undefine issued; calls=%+v", mock.Calls)
		}
		if slices.Contains(call.Args, "--remove-all-storage") || !slices.Contains(call.Args, "abox-dev") {
			t.Errorf("undefine args = %v, want abox-dev without --remove-all-storage", call.Args)
		}
	})
	t.Run("domain started since the halt check is not undefined", func(t *testing.T) {
		inst, paths := preV011Instance(t)
		mock := legacyDomainMock(t, true, paths.Disk, "running")
		removed, err := New().(*Backend).RemoveLegacyDomain(inst, paths)
		if err == nil || removed {
			t.Fatalf("RemoveLegacyDomain = %v, %v; want a not-stopped refusal", removed, err)
		}
		if findCall(mock.Calls, "undefine") != nil {
			t.Errorf("running domain was undefined; calls=%+v", mock.Calls)
		}
	})
	t.Run("another user's domain is left alone", func(t *testing.T) {
		inst, paths := preV011Instance(t)
		mock := legacyDomainMock(t, true, "/home/someone-else/disk.qcow2", "shut off")
		removed, err := New().(*Backend).RemoveLegacyDomain(inst, paths)
		if err != nil || removed {
			t.Fatalf("RemoveLegacyDomain = %v, %v; want not removed", removed, err)
		}
		if findCall(mock.Calls, "undefine") != nil {
			t.Errorf("foreign domain was undefined; calls=%+v", mock.Calls)
		}
	})
	t.Run("absent domain", func(t *testing.T) {
		inst, paths := preV011Instance(t)
		legacyDomainMock(t, false, "", "")
		if removed, err := New().(*Backend).RemoveLegacyDomain(inst, paths); err != nil || removed {
			t.Fatalf("RemoveLegacyDomain = %v, %v; want not removed", removed, err)
		}
	})
}
