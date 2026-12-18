package up

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

type filterModeSetter struct {
	label string
	set   func(f *factory.Factory, name, mode string) error
}

// filterModeSetters is a test seam.
var filterModeSetters = []filterModeSetter{{"DNS", setDNSMode}, {"HTTP", setHTTPMode}}

// resendSignalFn re-delivers a signal to this process; a test seam so tests can
// observe the re-delivery instead of being terminated by it.
var resendSignalFn = func(s os.Signal) {
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Signal(s)
	}
}

// provisionFilters exists because a defer in doProvision cannot restore active
// mode: Ctrl-C in the TUI exits the process while provisioning is still running.
type provisionFilters struct {
	f    *factory.Factory
	name string

	mu         sync.Mutex
	passive    bool  // the filters may be in passive mode
	closed     bool  // abox up is ending; do not switch to passive again
	restoreErr error // kept so a caller racing the failed attempt still sees it
	reported   bool
}

func newProvisionFilters(f *factory.Factory, name string) *provisionFilters {
	return &provisionFilters{f: f, name: name}
}

// A failed switch only warns: provisioning still works with the filters active.
func (p *provisionFilters) enterPassive(w io.Writer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("abox up is exiting; not switching filters to passive mode")
	}
	// Print before switching: a write to a closed stdout ends the process, and
	// it must not end with the filters passive.
	fmt.Fprintln(w, "Setting DNS and HTTP to passive mode for provisioning")
	// Set before switching so that even an unconfirmed switch is undone.
	p.passive = true
	var errs []error
	for _, s := range filterModeSetters {
		if err := s.set(p.f, p.name, "passive"); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.label, err))
		}
	}
	if len(errs) > 0 {
		logging.Warn("failed to set passive mode", "error", errors.Join(errs...), "instance", p.name)
	}
	return nil
}

// reportRestoreError prints a failed restore once, however many paths see it.
func (p *provisionFilters) reportRestoreError(errOut io.Writer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.restoreErr != nil && !p.reported {
		p.reported = true
		fmt.Fprintln(errOut, p.restoreErr)
	}
}

func (p *provisionFilters) restore(w io.Writer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if !p.passive {
		return p.restoreErr
	}
	p.passive = false

	var failed []string
	var errs []error
	for _, s := range filterModeSetters {
		if err := s.set(p.f, p.name, "active"); err != nil {
			failed = append(failed, s.label)
			errs = append(errs, fmt.Errorf("%s: %w", s.label, err))
		}
	}
	if len(failed) > 0 {
		// The caller reports this; printing anything first could hit a closed stdout
		// and end the process before it does.
		p.restoreErr = fmt.Errorf("%s filtering for %q may still be in passive mode, allowing all traffic; run 'abox net filter %s active': %w",
			strings.Join(failed, " and "), p.name, p.name, errors.Join(errs...))
		return p.restoreErr
	}
	fmt.Fprintln(w, "DNS and HTTP set to active mode")
	return nil
}

// The signal is re-delivered after restoring so the process ends as it otherwise
// would. Signals ignored at startup (nohup) are left alone.
func (p *provisionFilters) restoreOnSignal(out, errOut io.Writer, sigs ...os.Signal) (stop func()) {
	var watched []os.Signal
	for _, s := range sigs {
		if !signal.Ignored(s) {
			watched = append(watched, s)
		}
	}
	if len(watched) == 0 {
		return func() {}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, watched...)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case s := <-ch:
			if err := p.restore(out); err != nil {
				p.reportRestoreError(errOut)
			}
			signal.Stop(ch)
			resendSignalFn(s)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
		<-finished
	}
}

// guardProvisioning makes run's provisioning restore active filtering however
// run ends. Output goes to the writers abox up started with, because after
// Ctrl-C the TUI worker may still own the factory's streams.
func guardProvisioning(opts *Options, name string, tuiOwnsSignals bool, run func() error) (err error) {
	out, errOut := opts.Factory.IO.Out, opts.Factory.IO.ErrOut
	opts.filters = newProvisionFilters(opts.Factory, name)

	// A write to a closed stdout or stderr would otherwise end the process with
	// the filters passive; with SIGPIPE caught it fails with EPIPE instead.
	// Notify rather than Ignore, since an ignored signal is inherited by ssh.
	brokenPipe := make(chan os.Signal, 1)
	signal.Notify(brokenPipe, syscall.SIGPIPE)
	defer signal.Stop(brokenPipe)

	// Bubble Tea turns SIGINT and SIGTERM into a normal return, which the
	// deferred restore below handles.
	sigs := []os.Signal{syscall.SIGHUP}
	if !tuiOwnsSignals {
		sigs = append(sigs, os.Interrupt, syscall.SIGTERM)
	}
	stop := opts.filters.restoreOnSignal(out, errOut, sigs...)
	defer stop()

	defer func() {
		rerr := opts.filters.restore(out)
		if rerr == nil || errors.Is(err, rerr) {
			return
		}
		// err did not carry it, e.g. the TUI was interrupted, so main would not print it.
		opts.filters.reportRestoreError(errOut)
		if _, canceled := errors.AsType[*cmdutil.ErrCancel](err); err == nil || canceled {
			err = &cmdutil.ErrSilent{}
		}
	}()
	return run()
}
