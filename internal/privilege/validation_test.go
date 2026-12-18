package privilege

import (
	"runtime"
	"testing"
)

func TestValidateBridgeName(t *testing.T) {
	tests := []struct {
		name    string
		bridge  string
		wantErr bool
	}{
		{"legacy abox prefix refused", "abox-myvm", true},
		{"legacy ab prefix refused", "ab-1a2b3c", true},
		{"valid vmnet", "vmnet2", false},
		{"valid abx-foo", "abx-foo", false},
		{"vmnet no digits", "vmnet", true},
		{"eth0", "eth0", true},
		{"vmnet with injection", "vmnet2;evil", true},
		{"no prefix", "br-myvm", true},
		{"empty", "", true},
		{"semicolon", "abx-vm;evil", true},
		{"pipe", "abx-vm|evil", true},
		{"ampersand", "abx-vm&evil", true},
		{"backtick", "abx-vm`evil`", true},
		{"dollar", "abx-$vm", true},
		{"space", "abx- vm", true},
		{"dot", "abx-vm.1", true},
		{"underscore", "abx-vm_1", true},
		{"valid with numbers", "abx-vm123", false},
		{"valid with hyphens", "abx-abc-def", false},
		{"exactly 15 chars", "abx-12345678901", false},
		{"16 chars too long", "abx-123456789012", true},
		{"legacy ab prefix at limit refused", "ab-123456789012", true},
		{"ab prefix over limit", "ab-1234567890123", true},
		{"valid abx prefix", "abx-1a2b3c4d5e6", false},
		{"abx prefix at limit", "abx-12345678901", false},
		{"abx prefix over limit", "abx-123456789012", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateBridgeName(tt.bridge)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateBridgeName(%q) error = %v, wantErr %v", tt.bridge, err, tt.wantErr)
			}
		})
	}
}

func TestValidateSocketPath(t *testing.T) {
	// ValidateSocketPath guards the Unix-domain helper socket path. Its
	// cleanliness check uses filepath.Clean, which rewrites '/'→'\' on Windows
	// and rejects every POSIX-style path in this table. The helper is unsupported
	// on Windows anyway (helper_other.go), so this is a unix-only concern.
	if runtime.GOOS == "windows" {
		t.Skip("ValidateSocketPath validates POSIX helper socket paths; helper is unsupported on Windows")
	}
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"valid absolute path", "/run/user/1000/abox.sock", false},
		{"valid clean path", "/tmp/test.sock", false},
		{"empty", "", true},
		{"relative path", "relative/path.sock", true},
		{"path with ..", "/run/user/../tmp/sock", true},
		{"trailing slash", "/run/user/1000/", true},
		{"double slash", "/run//user/1000/sock", true},
		{"dot segment", "/run/./user/sock", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSocketPath(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSocketPath(%q) error = %v, wantErr %v", tt.path, err, tt.wantErr)
			}
		})
	}
}
