package logutil

import (
	"io"
	"strings"
	"unicode/utf8"
)

// dropRune reports whether r must be removed before rendering guest-influenced
// text to a terminal:
//   - the C0 range and DEL, except tab, newline, and carriage return. This
//     includes ESC (0x1b), so ANSI/OSC escape sequences are neutralized;
//   - the C1 range U+0080–U+009F. CSI (U+009B) and OSC (U+009D) are honored
//     by some terminals as single-character equivalents of ESC [ and ESC ];
//   - Unicode bidi overrides/isolates and directional marks, which can visually
//     reorder a line to disguise its content.
func dropRune(r rune) bool {
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return false
	case r < 0x20 || r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f,
		r >= 0x202a && r <= 0x202e,
		r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// sanitizeInto appends the sanitized form of p to dst. Invalid UTF-8 bytes are
// dropped too: a bare 0x80–0x9F byte is an 8-bit C1 control on terminals that
// honor them, and nothing legitimate needs to render an invalid byte.
func sanitizeInto(dst []byte, p []byte) []byte {
	for i := 0; i < len(p); {
		c := p[i]
		if c < utf8.RuneSelf {
			if !dropRune(rune(c)) {
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(p[i:])
		if r == utf8.RuneError && size == 1 {
			i++ // invalid byte
			continue
		}
		if !dropRune(r) {
			dst = append(dst, p[i:i+size]...)
		}
		i += size
	}
	return dst
}

// SanitizeString drops terminal control characters from s (see dropRune) and
// any invalid UTF-8 bytes. Use it for one-shot strings; for streaming output
// use SanitizingWriter.
func SanitizeString(s string) string {
	return string(sanitizeInto(make([]byte, 0, len(s)), []byte(s)))
}

// lineBreaks replaces line-breaking characters with a space.
var lineBreaks = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ")

// SanitizeLine is SanitizeString for single-line display fields: it also
// replaces carriage returns and newlines with spaces, so a guest-controlled
// value cannot start a new line (or return the cursor to column 0) and paint
// over or forge adjacent output such as a status glyph.
func SanitizeLine(s string) string {
	return lineBreaks.Replace(SanitizeString(s))
}

// SanitizingWriter wraps an io.Writer, stripping terminal control characters
// from everything written through it. It exists to defend the operator's
// terminal from guest-influenced log content (Tetragon event fields, DNS query
// names, HTTP URLs, provisioning output) that could embed ANSI/OSC escape
// sequences to spoof output, hide activity, or exploit terminal emulator bugs.
// Only the rendered stream is sanitized; the on-disk log files remain
// byte-for-byte faithful for forensics and machine parsing.
type SanitizingWriter struct {
	w io.Writer
	// pending holds a trailing incomplete UTF-8 sequence (at most 3 bytes)
	// until the next Write shows how it ends, so a multibyte rune — or a C1
	// control or bidi override — split across writes is judged as a whole.
	pending []byte
}

// NewSanitizingWriter returns a SanitizingWriter wrapping w.
func NewSanitizingWriter(w io.Writer) *SanitizingWriter {
	return &SanitizingWriter{w: w}
}

// incompleteTail returns how many trailing bytes of p form a prefix of a
// multibyte rune that more input could still complete.
func incompleteTail(p []byte) int {
	for k := 1; k <= utf8.UTFMax-1 && k <= len(p); k++ {
		b := p[len(p)-k]
		if b < utf8.RuneSelf {
			return 0
		}
		if utf8.RuneStart(b) {
			if utf8.FullRune(p[len(p)-k:]) {
				return 0
			}
			return k
		}
	}
	return 0
}

// Write strips control characters from p and writes the remainder to the
// underlying writer. It always reports len(p) written (with a nil error on
// success) so callers that check n == len(p) — e.g. io.Copy — do not see a
// short write when bytes are legitimately dropped.
func (s *SanitizingWriter) Write(p []byte) (int, error) {
	data := append(append(make([]byte, 0, len(s.pending)+len(p)), s.pending...), p...)
	hold := incompleteTail(data)
	s.pending = append([]byte(nil), data[len(data)-hold:]...)
	clean := sanitizeInto(make([]byte, 0, len(data)), data[:len(data)-hold])
	if len(clean) > 0 {
		if _, err := s.w.Write(clean); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
