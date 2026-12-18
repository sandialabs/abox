package logutil

import (
	"bytes"
	"strings"
	"testing"
)

func TestSanitizeString(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain text unchanged", "hello world", "hello world"},
		{"tabs and newlines preserved", "a\tb\nc\r\n", "a\tb\nc\r\n"},
		{"ansi color escape stripped", "\x1b[31mred\x1b[0m", "[31mred[0m"},
		{"bell and backspace stripped", "a\x07b\x08c", "abc"},
		{"del stripped", "a\x7fb", "ab"},
		{"osc sequence esc stripped", "\x1b]0;title\x07", "]0;title"},
		{"utf8 multibyte preserved", "café — 日本語", "café — 日本語"},
		{"c1 csi stripped", "a\u009b31mb", "a31mb"},
		{"c1 osc and st stripped", "\u009d0;title\u009c", "0;title"},
		{"latin-1 supplement preserved", "\u00a0\u00e9", "\u00a0\u00e9"},
		{"lone c2 lead dropped (invalid utf-8)", "a\xc2", "a"},
		{"bare 8-bit c1 csi dropped", "a\x9bb", "ab"},
		{"invalid utf-8 dropped", "a\xff\xfeb", "ab"},
		{"bidi override dropped", "safe\u202eevil\u202c", "safeevil"},
		{"bidi isolate and marks dropped", "\u2066x\u2069\u200e\u200f\u061c", "x"},
		{"zero-width joiner kept (emoji sequences)", "a\u200db", "a\u200db"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SanitizeString(tt.in); got != tt.want {
				t.Errorf("SanitizeString(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSanitizingWriter(t *testing.T) {
	var buf bytes.Buffer
	w := NewSanitizingWriter(&buf)

	input := "line1\x1b[2Jline2\n\x07done\ttab"
	n, err := w.Write([]byte(input))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	// Write must report the full input length so io.Copy sees no short write.
	if n != len(input) {
		t.Errorf("Write returned n=%d, want %d (full input length)", n, len(input))
	}

	got := buf.String()
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x07) {
		t.Errorf("output still contains control bytes: %q", got)
	}
	if want := "line1[2Jline2\ndone\ttab"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestSanitizingWriter_MultibyteAcrossWrites(t *testing.T) {
	// A UTF-8 rune split across two Write calls must survive intact: sanitizing
	// operates byte-wise and only drops bytes < 0x20 / 0x7f, so continuation
	// bytes (>= 0x80) always pass through.
	var buf bytes.Buffer
	w := NewSanitizingWriter(&buf)

	full := []byte("日") // 3 bytes: e6 97 a5
	if _, err := w.Write(full[:1]); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if _, err := w.Write(full[1:]); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if got := buf.String(); got != "日" {
		t.Errorf("split multibyte rune corrupted: got %q", got)
	}
}

func TestSanitizeLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"a\nb", "a b"},
		{"a\r\nb", "a b"},
		{"spoof\r\x1b[32m✓ ok", "spoof [32m✓ ok"},
		{"tab\tkept", "tab\tkept"},
		{"x\u009by", "xy"},
	}
	for _, tt := range tests {
		if got := SanitizeLine(tt.in); got != tt.want {
			t.Errorf("SanitizeLine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSanitizingWriter_C1(t *testing.T) {
	write := func(t *testing.T, w *SanitizingWriter, chunks ...[]byte) {
		t.Helper()
		for _, c := range chunks {
			if _, err := w.Write(c); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("whole", func(t *testing.T) {
		var buf bytes.Buffer
		write(t, NewSanitizingWriter(&buf), []byte("x\u009byé"))
		if got := buf.String(); got != "xyé" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("csi split across writes", func(t *testing.T) {
		var buf bytes.Buffer
		write(t, NewSanitizingWriter(&buf), []byte{'a', 0xc2}, []byte{0x9b, 'b'})
		if got := buf.String(); got != "ab" {
			t.Errorf("got %q, want %q", got, "ab")
		}
	})
	t.Run("non-control c2 rune split across writes", func(t *testing.T) {
		var buf bytes.Buffer
		// U+00A0 = c2 a0: C1 lead byte, but not a control. An empty Write in
		// between must not flush or drop the held lead byte.
		write(t, NewSanitizingWriter(&buf), []byte{'a', 0xc2}, []byte{}, []byte{0xa0, 'b'})
		if got := buf.String(); got != "a b" {
			t.Errorf("got %q", got)
		}
	})
}

func TestSanitizingWriter_BidiSplitAcrossWrites(t *testing.T) {
	var buf bytes.Buffer
	w := NewSanitizingWriter(&buf)
	rlo := []byte("\u202e") // e2 80 ae
	for _, c := range [][]byte{[]byte("a"), rlo[:1], rlo[1:2], append(rlo[2:], 'b')} {
		if _, err := w.Write(c); err != nil {
			t.Fatal(err)
		}
	}
	if got := buf.String(); got != "ab" {
		t.Errorf("got %q, want %q", got, "ab")
	}
}
