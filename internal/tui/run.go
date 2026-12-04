package tui

import (
	"fmt"
	"io"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"
)

// WorkFunc is the signature for the background work function.
// It receives an io.Writer for normal output, an io.Writer for warnings/stderr,
// and a PhaseNotifier for step transitions.
type WorkFunc func(out io.Writer, errOut io.Writer, notify PhaseNotifier) error

// Run executes a bubbletea step-checklist TUI. It creates the program,
// spawns workFn in a goroutine, and blocks until the TUI exits.
// On failure the TUI stays open for scrolling until dismissed, provided stdin
// is a terminal and holding is not disabled (see holdDisabled).
func Run(label string, steps []Step, done DoneConfig, workFn WorkFunc) error {
	done.HoldOnError = stdinIsTerminal() && !holdDisabled(os.Getenv)
	model := NewStepModel(label, steps, done)
	p := tea.NewProgram(model, tea.WithoutCatchPanics())

	writer := NewProgressWriter(p)
	warnWriter := NewWarnWriter(p)
	notify := &TUINotifier{Program: p}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				writer.Flush()
				warnWriter.Flush()
				p.Send(allDoneMsg{err: fmt.Errorf("panic: %v", r)})
			}
		}()
		workErr := workFn(writer, warnWriter, notify)
		writer.Flush()
		warnWriter.Flush()
		p.Send(allDoneMsg{err: workErr})
	}()

	finalModel, err := p.Run()
	if err != nil {
		return err
	}

	if m, ok := finalModel.(StepModel); ok && m.Err() != nil {
		return m.Err()
	}

	return nil
}

// stdinIsTerminal reports whether stdin is a terminal. bubbletea itself falls
// back to /dev/tty for input, but a redirected stdin is a strong hint that the
// run is non-interactive (scripts, CI under a pty), where holding the TUI open
// on failure would wait forever.
//
// Uses isatty rather than os.ModeCharDevice: /dev/null is a character device.
func stdinIsTerminal() bool {
	return term.IsTerminal(os.Stdin.Fd())
}

// Environment variables that disable holding the TUI open on failure.
const (
	// EnvTUIHold set to 0, false, or no disables the hold (for automation that
	// runs abox under a pty with nobody watching, e.g. agent harnesses).
	EnvTUIHold = "ABOX_TUI_HOLD"
	// envCI is the conventional "running in CI" variable; any non-empty value
	// disables the hold.
	envCI = "CI"
)

// holdDisabled reports whether the environment opts out of holding the TUI
// open on failure. A pty on stdin does not prove a human is watching, and a
// held TUI waits for a keypress forever.
func holdDisabled(getenv func(string) string) bool {
	if getenv(envCI) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(getenv(EnvTUIHold))) {
	case "0", "false", "no":
		return true
	}
	return false
}
