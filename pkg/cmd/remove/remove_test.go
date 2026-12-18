package remove

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

type mockPrompter struct {
	confirmResult bool
}

func (m *mockPrompter) Confirm(msg string) bool                               { return m.confirmResult }
func (m *mockPrompter) ConfirmWithDefault(msg string, defaultYes bool) bool   { return m.confirmResult }
func (m *mockPrompter) Select(promptMsg string, options []cmdutil.Option) int { return 0 }
func (m *mockPrompter) SelectWithGroups(promptMsg string, groups map[string][]cmdutil.Option, groupOrder []string) int {
	return 0
}
func (m *mockPrompter) Input(prompt string, defaultValue string) string { return defaultValue }
func (m *mockPrompter) MultiSelect(prompt string, options []cmdutil.Option) []int {
	return nil
}

func TestNewCmdRemove_ForceFlag(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{
		IO:          ios,
		ColorScheme: cmdutil.NewColorScheme(false),
		Prompter:    &mockPrompter{confirmResult: true},
	}

	var gotOpts *Options
	cmd := NewCmdRemove(f, func(o *Options) error {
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

func TestNewCmdRemove_MultipleInstances(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{
		IO:          ios,
		ColorScheme: cmdutil.NewColorScheme(false),
		Prompter:    &mockPrompter{confirmResult: true},
	}

	var gotOpts *Options
	cmd := NewCmdRemove(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"--force", "a", "b", "c"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	want := []string{"a", "b", "c"}
	if len(gotOpts.Names) != len(want) {
		t.Fatalf("Names length = %d, want %d", len(gotOpts.Names), len(want))
	}
	for i, name := range want {
		if gotOpts.Names[i] != name {
			t.Errorf("Names[%d] = %q, want %q", i, gotOpts.Names[i], name)
		}
	}
}

// legacyBackend is a mock libvirt backend with the pre-v0.11 capabilities,
// recording which teardown paths ran.
type legacyBackend struct {
	*mock.Backend
	haltErr       error
	removeErr     error
	domainRemoved bool
}

func (b *legacyBackend) EnsureLegacyHalted(*config.Instance, *config.Paths) error { return b.haltErr }

func (b *legacyBackend) RemoveLegacyDomain(*config.Instance, *config.Paths) (bool, error) {
	if b.removeErr != nil {
		return false, b.removeErr
	}
	b.domainRemoved = true
	return true, nil
}

type removeRec struct {
	networkDeleted, egressRemoved, vmRemoved bool
}

// setupRemove seeds a libvirt instance "dev" recording bridge, backed by a
// recording mock registered as the libvirt backend.
func setupRemove(t *testing.T, bridge string, haltErr error) (*Options, *legacyBackend, *removeRec, *bytes.Buffer) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	rec := &removeRec{}
	be := &legacyBackend{haltErr: haltErr, Backend: &mock.Backend{
		NameFunc: func() string { return "libvirt" },
		VMFunc: func() backend.VMManager {
			return &mock.VMManager{
				ExistsFunc: func(string) bool { return true },
				RemoveFunc: func(context.Context, string) error { rec.vmRemoved = true; return nil },
			}
		},
		NetworkFunc: func() backend.NetworkManager {
			return &mock.NetworkManager{
				ExistsFunc: func(string) bool { return true },
				DeleteFunc: func(context.Context, string) error { rec.networkDeleted = true; return nil },
			}
		},
		EgressControllerFunc: func() backend.EgressController {
			return &mock.EgressController{RemoveFunc: func(context.Context, *config.Instance) error {
				rec.egressRemoved = true
				return nil
			}}
		},
	}}
	backend.ResetForTesting()
	t.Cleanup(backend.ResetForTesting)
	backend.Register("libvirt", 10, func() backend.Backend { return be })

	inst := &config.Instance{
		Version: config.CurrentInstanceVersion, Name: "dev", Backend: "libvirt",
		CPUs: 2, Memory: 4096, Base: "ubuntu-24.04", Disk: "20G",
		Subnet: "10.10.10.0/24", Gateway: "10.10.10.1", IPAddress: "10.10.10.10",
		Bridge: bridge, MACAddress: "52:54:00:aa:bb:cc",
	}
	paths, err := config.GetPaths(inst.Name)
	if err != nil {
		t.Fatalf("GetPaths: %v", err)
	}
	if err := config.EnsureDirs(paths); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := config.Save(inst, paths); err != nil {
		t.Fatalf("Save: %v", err)
	}

	ios, _, out, _ := iostreams.Test()
	f := factory.New()
	f.IO = ios
	f.Prompter = &mockPrompter{confirmResult: true}
	opts := &Options{Factory: f, Force: true}
	return opts, be, rec, out
}

func TestRunRemove_PreV011LeavesSharedObjects(t *testing.T) {
	opts, be, rec, out := setupRemove(t, config.LegacyBridgeName("dev"), nil)

	if err := runRemove(context.Background(), opts, "dev"); err != nil {
		t.Fatalf("runRemove: %v", err)
	}
	if !be.domainRemoved {
		t.Error("owned legacy domain was not removed through the backend capability")
	}
	if rec.networkDeleted || rec.egressRemoved || rec.vmRemoved {
		t.Errorf("shared-named objects touched: %+v", rec)
	}
	if config.Exists("dev") {
		t.Error("instance data was not deleted")
	}
	sum := sha256.Sum256([]byte("abox-dev"))
	chain := "ABOX-" + hex.EncodeToString(sum[:8])
	for _, want := range []string{"net-undefine abox-dev", "nwfilter-undefine abox-dev-traffic", "-D INPUT -i abox-dev -j " + chain, "ip6tables"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("cleanup printout lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRunRemove_PreV011RunningRefused(t *testing.T) {
	opts, be, rec, _ := setupRemove(t, config.LegacyBridgeName("dev"), errors.New("VM is running"))

	if err := runRemove(context.Background(), opts, "dev"); err == nil {
		t.Fatal("runRemove succeeded on a running pre-v0.11 instance")
	}
	if be.domainRemoved || rec.networkDeleted || rec.egressRemoved || !config.Exists("dev") {
		t.Errorf("refused remove still tore things down: domain=%v %+v", be.domainRemoved, rec)
	}
}

func TestRunRemove_ForeignNamesSkipsHostObjects(t *testing.T) {
	opts, be, rec, _ := setupRemove(t, config.GenerateBridgeName(os.Getuid()+1, "dev"), nil)

	if err := runRemove(context.Background(), opts, "dev"); err != nil {
		t.Fatalf("runRemove: %v", err)
	}
	if be.domainRemoved || rec.networkDeleted || rec.egressRemoved || rec.vmRemoved {
		t.Errorf("another uid's objects touched: domain=%v %+v", be.domainRemoved, rec)
	}
	if config.Exists("dev") {
		t.Error("instance data was not deleted")
	}
}

func TestRunRemove_CurrentNamesFullCleanup(t *testing.T) {
	opts, _, rec, _ := setupRemove(t, config.GenerateBridgeName(os.Getuid(), "dev"), nil)

	if err := runRemove(context.Background(), opts, "dev"); err != nil {
		t.Fatalf("runRemove: %v", err)
	}
	if !rec.vmRemoved || !rec.networkDeleted || !rec.egressRemoved {
		t.Errorf("current-scheme cleanup incomplete: %+v", rec)
	}
}

// TestRunRemove_PreV011DomainRemovalFailureKeepsData: if the old VM cannot be
// undefined (e.g. it was started after the up-front halt check), remove must
// stop before deleting the disk that VM still uses.
func TestRunRemove_PreV011DomainRemovalFailureKeepsData(t *testing.T) {
	opts, be, rec, _ := setupRemove(t, config.LegacyBridgeName("dev"), nil)
	be.removeErr = errors.New("instance \"dev\"'s VM (abox-dev) is not stopped (state: running)")

	if err := runRemove(context.Background(), opts, "dev"); err == nil {
		t.Fatal("runRemove succeeded although the old VM could not be removed")
	}
	if !config.Exists("dev") {
		t.Error("instance data was deleted although its VM is still defined")
	}
	if rec.networkDeleted || rec.egressRemoved {
		t.Errorf("shared-named objects touched: %+v", rec)
	}
}
