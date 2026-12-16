package restart

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmd/start"
	"github.com/sandialabs/abox/pkg/cmd/stop"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

func testFactory() *factory.Factory {
	ios, _, _, _ := iostreams.Test()
	return &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}
}

// stubRuns replaces the stop/start seams for one test.
func stubRuns(t *testing.T, stopFn func(context.Context, *stop.Options, string) error, startFn func(context.Context, *start.Options, string) error) {
	t.Helper()
	prevStop, prevStart := stopRunFn, startRunFn
	stopRunFn, startRunFn = stopFn, startFn
	t.Cleanup(func() { stopRunFn, startRunFn = prevStop, prevStart })
}

func TestNewCmdRestart_FlagParsing(t *testing.T) {
	var got *Options
	cmd := NewCmdRestart(testFactory(), func(o *Options) error { got = o; return nil })
	cmd.SetArgs([]string{"-f", "a", "b"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got == nil || !got.Force || len(got.Names) != 2 {
		t.Fatalf("opts = %+v, want Force and two names", got)
	}
}

func TestNewCmdRestart_RequiresName(t *testing.T) {
	cmd := NewCmdRestart(testFactory(), func(*Options) error {
		t.Fatal("runF must not be called without a name")
		return nil
	})
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error with no instance name")
	}
}

// TestRunRestart_StopsThenStarts pins the sequencing and that stop's options
// (force, brief) and the shared Factory are passed through.
func TestRunRestart_StopsThenStarts(t *testing.T) {
	f := testFactory()
	var calls []string
	stubRuns(t,
		func(_ context.Context, o *stop.Options, name string) error {
			if o.Factory != f || !o.Force || !o.Brief {
				t.Errorf("stop opts = %+v, want shared factory, Force, Brief", o)
			}
			calls = append(calls, "stop:"+name)
			return nil
		},
		func(_ context.Context, o *start.Options, name string) error {
			if o.Factory != f || !o.Brief {
				t.Errorf("start opts = %+v, want shared factory, Brief", o)
			}
			calls = append(calls, "start:"+name)
			return nil
		})

	if err := runRestart(context.Background(), &Options{Factory: f, Force: true}, "dev"); err != nil {
		t.Fatalf("runRestart: %v", err)
	}
	if strings.Join(calls, ",") != "stop:dev,start:dev" {
		t.Errorf("calls = %v, want stop then start", calls)
	}
}

// TestRunRestart_StopFailureSkipsStart: a VM that did not stop must not be
// started again (start would take the already-running path and mask the error).
func TestRunRestart_StopFailureSkipsStart(t *testing.T) {
	stubRuns(t,
		func(context.Context, *stop.Options, string) error { return errors.New("boom") },
		func(context.Context, *start.Options, string) error {
			t.Error("start must not run after a failed stop")
			return nil
		})

	err := runRestart(context.Background(), &Options{Factory: testFactory()}, "dev")
	if err == nil || !strings.Contains(err.Error(), "failed to stop") {
		t.Fatalf("err = %v, want wrapped stop failure", err)
	}
}

// TestRunRestart_StartKeepsInteractivePrivilege is the regression test for the
// restart bug fixed in f1427d3: stop scopes non-interactive privilege to its
// own teardown, so the start half of a restart must still be allowed to
// escalate interactively.
func TestRunRestart_StartKeepsInteractivePrivilege(t *testing.T) {
	f := testFactory()
	f.SetNonInteractivePrivilege(false)
	stubRuns(t,
		func(_ context.Context, o *stop.Options, _ string) error {
			// Mirror what stop does: scope non-interactive mode to its body.
			restore := o.Factory.PushNonInteractivePrivilege(true)
			defer restore()
			return nil
		},
		func(_ context.Context, o *start.Options, _ string) error {
			if o.Factory.NonInteractivePrivilege() {
				t.Error("start ran with non-interactive privilege left over from stop")
			}
			return nil
		})

	if err := runRestart(context.Background(), &Options{Factory: f}, "dev"); err != nil {
		t.Fatalf("runRestart: %v", err)
	}
}
