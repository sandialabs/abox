package list

import (
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

func TestNewCmdList_JSON(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdList(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{"--json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	if !gotOpts.Exporter.Enabled() {
		t.Error("expected Exporter.Enabled() to be true when --json is passed")
	}
}

func TestNewCmdList_Default(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios, ColorScheme: cmdutil.NewColorScheme(false)}

	var gotOpts *Options
	cmd := NewCmdList(f, func(o *Options) error {
		gotOpts = o
		return nil
	})
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOpts == nil {
		t.Fatal("runF was not called")
	}
	if gotOpts.Exporter.Enabled() {
		t.Error("expected Exporter.Enabled() to be false by default")
	}
	if gotOpts.Factory != f {
		t.Error("expected Factory to be the one passed to NewCmdList")
	}
}

func TestColorizeState(t *testing.T) {
	f := &factory.Factory{ColorScheme: cmdutil.NewColorScheme(true)}
	tests := []struct {
		state string
		want  string // expected ANSI color code, "" for uncolored
	}{
		{"running", "32"},
		{"stopped", "31"},
		{"paused", "33"},
		{"unknown", ""},
	}
	for _, tt := range tests {
		t.Run(tt.state, func(t *testing.T) {
			got := colorizeState(f, tt.state)
			if tt.want == "" {
				if got != tt.state {
					t.Errorf("colorizeState(%q) = %q, want uncolored", tt.state, got)
				}
				return
			}
			if !strings.Contains(got, "\x1b["+tt.want+"m") {
				t.Errorf("colorizeState(%q) = %q, want color code %s", tt.state, got, tt.want)
			}
		})
	}
}
