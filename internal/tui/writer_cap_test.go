package tui

import (
	"bytes"
	"testing"
)

// TestNextLine_CapsUnterminatedOutput: output that never contains a newline
// (e.g. a runaway guest provisioning script) must be emitted in bounded
// chunks rather than buffered without limit.
func TestNextLine_CapsUnterminatedOutput(t *testing.T) {
	buf := bytes.Repeat([]byte("x"), maxPendingLine+10)
	line, ok := nextLine(&buf)
	if !ok || len(line) != maxPendingLine {
		t.Fatalf("got ok=%v len=%d, want a %d-byte chunk", ok, len(line), maxPendingLine)
	}
	if len(buf) != 10 {
		t.Errorf("remaining = %d, want 10", len(buf))
	}
	if _, ok := nextLine(&buf); ok {
		t.Error("short unterminated remainder must stay buffered")
	}

	buf = []byte("a\nb")
	if line, ok := nextLine(&buf); !ok || line != "a" || string(buf) != "b" {
		t.Errorf("newline split: line=%q ok=%v rest=%q", line, ok, buf)
	}
}
