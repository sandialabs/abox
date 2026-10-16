package privilege

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/version"
)

func TestCheckHelperVersion(t *testing.T) {
	tests := []struct {
		name      string
		replyBody string
		wantErr   string // substring the error must contain; empty means no error
	}{
		{
			name:      "exact match",
			replyBody: fmt.Sprintf("pong %s %s", version.Version, version.Commit),
			wantErr:   "",
		},
		{
			name:      "version mismatch",
			replyBody: fmt.Sprintf("pong v0.0.0-other %s", version.Commit),
			wantErr:   "version mismatch",
		},
		{
			name:      "commit mismatch",
			replyBody: fmt.Sprintf("pong %s deadbeef", version.Version),
			wantErr:   "version mismatch",
		},
		{
			name:      "bare pong from old helper",
			replyBody: "pong",
			wantErr:   "reinstall the helper with 'make install-helper'",
		},
		{
			name:      "garbage reply",
			replyBody: "not-a-pong at all",
			wantErr:   "unexpected ping reply",
		},
		{
			name:      "too many fields",
			replyBody: fmt.Sprintf("pong %s %s extra", version.Version, version.Commit),
			wantErr:   "malformed ping reply",
		},
		{
			name:      "empty reply",
			replyBody: "",
			wantErr:   "unexpected ping reply",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckHelperVersion(tt.replyBody)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestCheckHelperVersionMismatchMentionsBothSides(t *testing.T) {
	err := CheckHelperVersion("pong v9.9.9 deadbeef")
	if err == nil {
		t.Fatal("expected error for mismatched helper version")
	}
	for _, want := range []string{"v9.9.9", "deadbeef", version.Version, version.Commit, "make install-helper"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected error to contain %q, got %q", want, err.Error())
		}
	}
}
