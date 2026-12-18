package config

import (
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/backend/backendtest"
)

// isolateInstances points the config package at an empty temp data dir so the
// collision scan never reads the invoking user's real instances.
func isolateInstances(t *testing.T) {
	t.Helper()
	// Short root, not t.TempDir(): seedInstance runs EnsureDirs, which rejects
	// socket paths over the macOS sun_path limit.
	t.Setenv("XDG_DATA_HOME", backendtest.ShortDataHome(t))
	t.Setenv("HOME", t.TempDir())
}

// seedInstance saves a minimal instance using subnet.
func seedInstance(t *testing.T, name, subnet string) {
	t.Helper()
	paths, err := GetPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureDirs(paths); err != nil {
		t.Fatal(err)
	}
	inst := DefaultInstance(name)
	inst.Subnet = subnet
	if err := Save(inst, paths); err != nil {
		t.Fatal(err)
	}
}

func TestValidateSubnet(t *testing.T) {
	tests := []struct {
		subnet      string
		wantGateway string
		wantErr     string
	}{
		// Accepted: RFC 1918 and RFC 6598 space.
		{"10.10.10.0/24", "10.10.10.1", ""},
		{"172.16.5.0/24", "172.16.5.1", ""},
		{"172.31.255.0/24", "172.31.255.1", ""},
		{"192.168.200.0/24", "192.168.200.1", ""},
		{"100.64.0.0/24", "100.64.0.1", ""},
		{"100.127.255.0/24", "100.127.255.1", ""},

		// Rejected: would hijack or blackhole host traffic to routed space.
		{"8.8.8.0/24", "", "not in a private range"},
		{"1.1.1.0/24", "", "not in a private range"},
		{"172.32.0.0/24", "", "not in a private range"},
		{"172.15.0.0/24", "", "not in a private range"},
		{"100.128.0.0/24", "", "not in a private range"},
		{"127.0.0.0/24", "", "not in a private range"},
		{"169.254.1.0/24", "", "not in a private range"},
		{"0.0.0.0/24", "", "not in a private range"},
		{"224.0.0.0/24", "", "not in a private range"},
		{"240.0.0.0/24", "", "not in a private range"},

		// Rejected on shape.
		{"10.10.0.0/16", "", "must be /24"},
		{"10.10.10.5/24", "", "must end with .0"},
		{"fd00::/64", "", "must be /24"},
		{"not-a-cidr", "", "invalid subnet"},
	}
	for _, tt := range tests {
		t.Run(tt.subnet, func(t *testing.T) {
			isolateInstances(t)
			gw, _, err := ValidateSubnet(tt.subnet)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ValidateSubnet(%q) err = %v, want containing %q", tt.subnet, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateSubnet(%q) unexpected error: %v", tt.subnet, err)
			}
			if gw != tt.wantGateway {
				t.Errorf("gateway = %q, want %q", gw, tt.wantGateway)
			}
		})
	}
}

// TestValidateSubnet_ConflictsWithExistingInstance checks the collision scan
// compares networks, not strings: a recorded subnet spelled non-canonically
// still conflicts.
func TestValidateSubnet_ConflictsWithExistingInstance(t *testing.T) {
	isolateInstances(t)
	seedInstance(t, "canonical", "10.10.20.0/24")
	seedInstance(t, "sloppy", "10.10.30.7/24") // host bits set, same /24 as 10.10.30.0/24

	for subnet, owner := range map[string]string{
		"10.10.20.0/24": "canonical",
		"10.10.30.0/24": "sloppy",
	} {
		_, _, err := ValidateSubnet(subnet)
		if err == nil || !strings.Contains(err.Error(), owner) {
			t.Errorf("ValidateSubnet(%q) err = %v, want conflict with %q", subnet, err, owner)
		}
	}
	if _, _, err := ValidateSubnet("10.10.40.0/24"); err != nil {
		t.Errorf("free subnet rejected: %v", err)
	}
}
