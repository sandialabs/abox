package up

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

type modeRecorder struct {
	mu         sync.Mutex
	modes      []string
	failActive map[string]bool
}

func (r *modeRecorder) setter(label string) func(*factory.Factory, string, string) error {
	return func(_ *factory.Factory, _ string, mode string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if mode == "active" && r.failActive[label] {
			return errors.New("dial unix " + label + ".sock: connection refused")
		}
		r.modes = append(r.modes, label+":"+mode)
		return nil
	}
}

func (r *modeRecorder) recorded() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.modes, ",")
}

func stubFilterModes(t *testing.T, r *modeRecorder) {
	t.Helper()
	orig := filterModeSetters
	filterModeSetters = []filterModeSetter{{"DNS", r.setter("dns")}, {"HTTP", r.setter("http")}}
	t.Cleanup(func() { filterModeSetters = orig })
}

func testOptions(t *testing.T) (*Options, *bytes.Buffer) {
	t.Helper()
	f := factory.New()
	ios, _, _, stderr := iostreams.Test()
	f.IO = ios
	return &Options{Factory: f}, stderr
}

func TestUpRestoresActiveFilteringWhenItEndsDuringProvisioning(t *testing.T) {
	rec := &modeRecorder{}
	stubFilterModes(t, rec)
	opts, _ := testOptions(t)

	// Ctrl-C in the TUI: abox up returns while provisioning, and its own deferred
	// restore, are still pending on the worker goroutine.
	interrupted := errors.New("interrupted")
	err := guardProvisioning(opts, "dev", true, func() error {
		if err := opts.filters.enterPassive(io.Discard); err != nil {
			t.Fatalf("enterPassive: %v", err)
		}
		return interrupted
	})

	if !errors.Is(err, interrupted) {
		t.Fatalf("err = %v, want %v", err, interrupted)
	}
	if got := rec.recorded(); got != "dns:passive,http:passive,dns:active,http:active" {
		t.Fatalf("modes = %s, want both filters passive then active", got)
	}
	if err := opts.filters.enterPassive(io.Discard); err == nil {
		t.Fatal("the still-running provisioning could switch the filters back to passive")
	}
	if err := opts.filters.restore(io.Discard); err != nil || rec.recorded() != "dns:passive,http:passive,dns:active,http:active" {
		t.Fatalf("late restore: err=%v modes=%s, want no further switch", err, rec.recorded())
	}
}

func TestUpReportsFailedRestoreOnItsOwnStderr(t *testing.T) {
	stubFilterModes(t, &modeRecorder{failActive: map[string]bool{"dns": true, "http": true}})
	opts, stderr := testOptions(t)

	err := guardProvisioning(opts, "dev", true, func() error {
		// The TUI worker still owns the factory's streams after Ctrl-C.
		opts.Factory.IO.SetOutputSplit(io.Discard, io.Discard)
		return opts.filters.enterPassive(io.Discard)
	})

	if _, ok := errors.AsType[*cmdutil.ErrSilent](err); !ok {
		t.Fatalf("err = %v, want a non-zero exit", err)
	}
	if !strings.Contains(stderr.String(), "abox net filter dev active") {
		t.Fatalf("stderr = %q, want the command that re-enables filtering", stderr.String())
	}
}

func TestSignalRestoresActiveFilteringBeforeTheProcessEnds(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("SIGHUP is ignored (running under nohup)")
	}
	rec := &modeRecorder{}
	stubFilterModes(t, rec)
	resent := make(chan os.Signal, 1)
	orig := resendSignalFn
	resendSignalFn = func(s os.Signal) { resent <- s }
	t.Cleanup(func() { resendSignalFn = orig })

	opts, _ := testOptions(t)
	filters := newProvisionFilters(opts.Factory, "dev")
	stop := filters.restoreOnSignal(io.Discard, io.Discard, syscall.SIGHUP)
	defer stop()
	if err := filters.enterPassive(io.Discard); err != nil {
		t.Fatalf("enterPassive: %v", err)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill: %v", err)
	}
	select {
	case s := <-resent:
		if s != syscall.SIGHUP {
			t.Fatalf("resent %v, want SIGHUP", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("signal was not handled")
	}
	if got := rec.recorded(); got != "dns:passive,http:passive,dns:active,http:active" {
		t.Fatalf("modes = %s, want both filters passive then active", got)
	}
}

func TestFailedRestoreIsReportedOnceWhetherOrNotRunReturnsIt(t *testing.T) {
	stubFilterModes(t, &modeRecorder{failActive: map[string]bool{"dns": true, "http": true}})

	opts, stderr := testOptions(t)
	err := guardProvisioning(opts, "dev", false, func() error {
		_ = opts.filters.enterPassive(io.Discard)
		return opts.filters.restore(io.Discard)
	})
	if err == nil || !strings.Contains(err.Error(), "abox net filter dev active") || stderr.Len() != 0 {
		t.Fatalf("returned failure: err=%v stderr=%q, want it in err only", err, stderr.String())
	}

	// The worker's restore failed, then Ctrl-C ended the TUI and dropped its error.
	opts, stderr = testOptions(t)
	err = guardProvisioning(opts, "dev", true, func() error {
		_ = opts.filters.enterPassive(io.Discard)
		_ = opts.filters.restore(io.Discard)
		return errors.New("interrupted")
	})
	if err == nil || !strings.Contains(stderr.String(), "abox net filter dev active") {
		t.Fatalf("dropped failure: err=%v stderr=%q, want it on stderr", err, stderr.String())
	}
}

func TestFailedRestoreNamesTheFilterLeftPassive(t *testing.T) {
	stubFilterModes(t, &modeRecorder{failActive: map[string]bool{"dns": true}})
	filters := newProvisionFilters(factory.New(), "dev")

	_ = filters.enterPassive(io.Discard)
	err := filters.restore(io.Discard)

	if err == nil || !strings.HasPrefix(err.Error(), "DNS filtering") {
		t.Fatalf("err = %v, want it to name DNS only", err)
	}
}

func TestFailedRestoreWritesNothingBeforeReturningTheError(t *testing.T) {
	stubFilterModes(t, &modeRecorder{failActive: map[string]bool{"dns": true}})
	filters := newProvisionFilters(factory.New(), "dev")
	_ = filters.enterPassive(io.Discard)

	var out bytes.Buffer
	if err := filters.restore(&out); err == nil {
		t.Fatal("restore succeeded")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q; a write to a closed pipe here would end the process before the error is reported", out.String())
	}
}
