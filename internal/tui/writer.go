package tui

import (
	"bytes"
	"sync"

	tea "charm.land/bubbletea/v2"
)

// ProgressWriter implements io.Writer and sends each complete line as a
// tea.Msg to the bubbletea program. Partial lines are buffered until a
// newline is received.
type ProgressWriter struct {
	mu      sync.Mutex
	program *tea.Program
	buf     []byte
}

// NewProgressWriter creates a ProgressWriter that sends lines to p.
func NewProgressWriter(p *tea.Program) *ProgressWriter {
	return &ProgressWriter{
		program: p,
	}
}

// Write implements io.Writer. It buffers input and sends each complete line
// as a ProgressMsg to the bubbletea program.
func (w *ProgressWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	n := len(p)
	w.buf = append(w.buf, p...)

	for {
		line, ok := nextLine(&w.buf)
		if !ok {
			break
		}
		if line != "" {
			w.program.Send(ProgressMsg{Line: line})
		}
	}

	return n, nil
}

// Flush sends any remaining partial line in the buffer.
func (w *ProgressWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.buf) > 0 {
		line := string(w.buf)
		w.buf = nil
		w.program.Send(ProgressMsg{Line: line})
	}
}

// WarnWriter implements io.Writer and sends each complete line as a
// WarnMsg to the bubbletea program. Partial lines are buffered until a
// newline is received.
type WarnWriter struct {
	mu      sync.Mutex
	program *tea.Program
	buf     []byte
}

// NewWarnWriter creates a WarnWriter that sends lines to p.
func NewWarnWriter(p *tea.Program) *WarnWriter {
	return &WarnWriter{
		program: p,
	}
}

// Write implements io.Writer. It buffers input and sends each complete line
// as a WarnMsg to the bubbletea program.
func (w *WarnWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	n := len(p)
	w.buf = append(w.buf, p...)

	for {
		line, ok := nextLine(&w.buf)
		if !ok {
			break
		}
		if line != "" {
			w.program.Send(WarnMsg{Line: line})
		}
	}

	return n, nil
}

// Flush sends any remaining partial line in the buffer.
func (w *WarnWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.buf) > 0 {
		line := string(w.buf)
		w.buf = nil
		w.program.Send(WarnMsg{Line: line})
	}
}

// maxPendingLine caps how much un-terminated output a writer buffers: a
// process (e.g. a guest provisioning script) that never emits a newline must
// not grow host memory without bound, so a longer run is split into lines.
const maxPendingLine = 64 << 10

// nextLine pops the next complete line from buf, or a maxPendingLine chunk of
// an over-long unterminated one. Lines are NOT sanitized here: abox's own
// output carries intentional color codes. Writers of untrusted guest output
// sanitize at the source (see pkg/cmd/provision).
func nextLine(buf *[]byte) (string, bool) {
	b := *buf
	idx := bytes.IndexByte(b, '\n')
	switch {
	case idx >= 0:
		*buf = b[idx+1:]
		return string(b[:idx]), true
	case len(b) >= maxPendingLine:
		*buf = b[maxPendingLine:]
		return string(b[:maxPendingLine]), true
	}
	return "", false
}
