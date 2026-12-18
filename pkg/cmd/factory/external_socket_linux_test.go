//go:build linux

package factory

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listenUnix binds a unix socket at path for the duration of the test.
func listenUnix(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

// TestValidateExternalSocketPath pins each check that keeps a planted
// ABOX_PRIVILEGE_SOCKET (e.g. /tmp/evil.sock) from becoming the privileged
// transport: absolute path, no symlink, real socket, owned by us, and inside
// the caller's secure runtime directory.
func TestValidateExternalSocketPath(t *testing.T) {
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	good := filepath.Join(runtimeDir, "helper.sock")
	listenUnix(t, good)

	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "evil.sock")
	listenUnix(t, outside)

	regular := filepath.Join(runtimeDir, "not-a-socket")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(runtimeDir, "link.sock")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, path, wantErr string
	}{
		{"valid socket in runtime dir", good, ""},
		{"relative path", "helper.sock", "must be absolute"},
		{"missing", filepath.Join(runtimeDir, "absent.sock"), "does not exist"},
		{"regular file", regular, "not a socket"},
		{"symlink to a socket elsewhere", link, "not a socket"},
		{"socket outside the runtime dir", outside, "secure runtime directory"},
		{"dot-dot escape from the runtime dir", filepath.Join(runtimeDir, "..", filepath.Base(outsideDir), "evil.sock"), "secure runtime directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateExternalSocketPath(tc.path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}

	t.Run("world-writable runtime dir refused", func(t *testing.T) {
		if err := os.Chmod(runtimeDir, 0o777); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(runtimeDir, 0o700) })
		if err := validateExternalSocketPath(good); err == nil {
			t.Fatal("a socket in a world-writable runtime dir was accepted")
		}
	})
}
