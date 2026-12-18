package export

import (
	"errors"
	"os"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/backend/mock"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

func TestNewCmdExport_FlagParsing(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdExport(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"--snapshot", "--force", "myvm"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	if !gotOpts.Snapshot {
		t.Error("expected Snapshot to be true")
	}
	if !gotOpts.Force {
		t.Error("expected Force to be true")
	}
	if gotOpts.Name != "myvm" {
		t.Errorf("Name = %q, want %q", gotOpts.Name, "myvm")
	}
}

func TestNewCmdExport_RequiresName(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	cmd := NewCmdExport(f, func(o *Options) error {
		t.Fatal("runF should not be called")
		return nil
	})
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when no name provided")
	}
}

func TestNewCmdExport_WithOutputPath(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdExport(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"myvm", "/tmp/output.tar.gz"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts.OutputPath != "/tmp/output.tar.gz" {
		t.Errorf("OutputPath = %q, want %q", gotOpts.OutputPath, "/tmp/output.tar.gz")
	}
}

// haltCheckerBackend is a mock backend with the LegacyHaltChecker capability.
type haltCheckerBackend struct {
	*mock.Backend
	err    error
	called bool
}

func (b *haltCheckerBackend) EnsureLegacyHalted(*config.Instance, *config.Paths) error {
	b.called = true
	return b.err
}

func TestEnsureExportable(t *testing.T) {
	current := &config.Instance{Name: "dev", Backend: "libvirt", Bridge: config.GenerateBridgeName(os.Getuid(), "dev")}
	legacy := &config.Instance{Name: "dev", Backend: "libvirt", Bridge: config.LegacyBridgeName("dev")}
	stopped := &mock.Backend{VMFunc: func() backend.VMManager {
		return &mock.VMManager{StateFunc: func(string) backend.VMState { return backend.VMStateStopped }}
	}}

	// Current instances use the VMManager state check.
	if err := ensureExportable(stopped, current, nil); err != nil {
		t.Errorf("current stopped instance: %v", err)
	}

	// Pre-v0.11 instances must go through the capability...
	hc := &haltCheckerBackend{Backend: stopped}
	if err := ensureExportable(hc, legacy, nil); err != nil || !hc.called {
		t.Errorf("legacy instance: err=%v called=%v, want the halt checker consulted", err, hc.called)
	}
	hc = &haltCheckerBackend{Backend: stopped, err: errors.New("running")}
	if err := ensureExportable(hc, legacy, nil); err == nil {
		t.Error("legacy instance: halt checker refusal was ignored")
	}

	// ...and fail closed on a backend that cannot check.
	if err := ensureExportable(stopped, legacy, nil); err == nil {
		t.Error("legacy instance on a backend without LegacyHaltChecker should be refused")
	}
}
