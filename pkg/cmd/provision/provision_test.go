package provision

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

func TestNewCmdProvision_FlagParsing(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdProvision(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"--script", "setup.sh", "--overlay", "/tmp/overlay", "myvm"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	if len(gotOpts.Scripts) != 1 || gotOpts.Scripts[0] != "setup.sh" {
		t.Errorf("Scripts = %v, want [setup.sh]", gotOpts.Scripts)
	}
	if gotOpts.Overlay != "/tmp/overlay" {
		t.Errorf("Overlay = %q, want %q", gotOpts.Overlay, "/tmp/overlay")
	}
	if gotOpts.Name != "myvm" {
		t.Errorf("Name = %q, want %q", gotOpts.Name, "myvm")
	}
}

func TestNewCmdProvision_RequiresName(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	cmd := NewCmdProvision(f, func(o *Options) error {
		t.Fatal("runF should not be called")
		return nil
	})
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when no name provided")
	}
}

func TestOpenProvisionLog_AppendsWithHeader(t *testing.T) {
	dir := t.TempDir()
	paths := &config.Paths{
		LogsDir:      filepath.Join(dir, "logs"), // not yet created
		ProvisionLog: filepath.Join(dir, "logs", "provision.log"),
	}

	for i, out := range []string{"first run\n", "second run\n"} {
		logW, err := openProvisionLog(paths, i+1)
		if err != nil {
			t.Fatalf("openProvisionLog: %v", err)
		}
		fmt.Fprint(logW, out)
		if err := logW.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	data, err := os.ReadFile(paths.ProvisionLog)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	got := string(data)
	if n := strings.Count(got, "==== abox provision "); n != 2 {
		t.Errorf("expected 2 run headers, got %d:\n%s", n, got)
	}
	for _, want := range []string{"(1 script(s)) ====\nfirst run\n", "(2 script(s)) ====\nsecond run\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("log missing %q:\n%s", want, got)
		}
	}

	info, err := os.Stat(paths.ProvisionLog)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("provision.log mode = %o, want 600", perm)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestBestEffortWriter_LogFailureDoesNotBreakTee(t *testing.T) {
	var console strings.Builder
	w := teeProvisionLog(&console, failingWriter{}, "provision.log")
	for _, line := range []string{"one\n", "two\n", "three\n"} {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("Write returned %v; log errors must not propagate", err)
		}
	}
	if got := console.String(); got != "one\ntwo\nthree\n" {
		t.Errorf("console = %q, want all lines", got)
	}
}

// failAfterWriter succeeds for n writes, then fails every write after that.
type failAfterWriter struct {
	n   int
	got strings.Builder
}

func (f *failAfterWriter) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("broken pipe")
	}
	f.n--
	return f.got.Write(p)
}

// TestTeeProvisionLog_ConsoleFailureStillLogs: os/exec drives the tee with an
// io.Copy that stops on the first write error, so a console that goes away
// mid-run (EPIPE under `abox provision | head`) must not cut the log off.
func TestTeeProvisionLog_ConsoleFailureStillLogs(t *testing.T) {
	const out = "line one\nline two\nline three\nline four\n"
	var log strings.Builder
	console := &failAfterWriter{n: 5}
	w := teeProvisionLog(console, &log, "provision.log")

	// OneByteReader forces many Write calls, like a streaming ssh session.
	if _, err := io.Copy(w, iotest.OneByteReader(strings.NewReader(out))); err != nil {
		t.Fatalf("io.Copy stopped: %v (a console failure must not abort the copy)", err)
	}
	if got := log.String(); got != out {
		t.Errorf("log = %q, want the full output %q", got, out)
	}
	if got := console.got.String(); got != out[:5] {
		t.Errorf("console = %q, want only the writes before it failed (%q)", got, out[:5])
	}
}
