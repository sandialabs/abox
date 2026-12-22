//go:build e2e

package e2e

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Permission checks in these tests are attempts, made by this process against
// files another account owns, and answered by the kernel. They do not ask
// `sudo -u <other> test -r` and the like: on Ubuntu 26.04 /usr/bin/test is
// rust-coreutils, whose -r/-w/-x read the mode bits against the euid and egid
// only and ignore supplementary groups, so it answers "no" for access a group
// grants.

// requireNoAccessGroups fails the test unless this process is unprivileged and
// holds none of gids, so that a refusal the test then sees means the file's
// owner-only bits held and not that the runner merely lacked a group the test
// forgot about. It reads the process's own credentials, which are what open(2)
// and access(2) use, rather than /etc/group.
func requireNoAccessGroups(t *testing.T, gids ...int) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Fatal("the runner is root, so every permission check would pass")
	}
	held, err := unix.Getgroups()
	if err != nil {
		t.Fatalf("getgroups: %v", err)
	}
	held = append(held, unix.Getegid())
	for _, gid := range gids {
		if slices.Contains(held, gid) {
			t.Fatalf("the runner holds gid %d, which grants the access this test expects to be refused", gid)
		}
	}
}

// wantDenied fails the test unless err is a permission refusal. Success means
// access was granted; any other error (missing file, wrong file type) would
// make the check vacuous.
func wantDenied(t *testing.T, what, path string, err error) {
	t.Helper()
	switch {
	case err == nil:
		t.Errorf("runner can %s %s", what, path)
	case !errors.Is(err, fs.ErrPermission):
		t.Errorf("%s %s failed for a reason other than permission, so it proves nothing: %v", what, path, err)
	}
}

// wantNoAccess checks, as the runner, that path (which another account owns)
// can be neither read nor written, or for a socket, not connected to. Its type
// is read as root, since the runner cannot see into the owner's directories.
func wantNoAccess(t *testing.T, path string) {
	t.Helper()
	out, err := exec.Command("sudo", "-n", "stat", "-c", "%F", path).CombinedOutput()
	if err != nil {
		t.Errorf("%s is missing, so checking access to it would prove nothing: %v %s", path, err, out)
		return
	}
	switch kind := strings.TrimSpace(string(out)); {
	case kind == "socket":
		c, err := net.Dial("unix", path)
		if err == nil {
			c.Close()
		}
		wantDenied(t, "connect to", path, err)
	case strings.HasPrefix(kind, "regular"):
		f, err := os.Open(path)
		if err == nil {
			f.Close()
		}
		wantDenied(t, "read", path, err)
		// O_APPEND without O_CREAT: creates nothing, and nothing is written.
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err == nil {
			f.Close()
		}
		wantDenied(t, "write", path, err)
	default:
		t.Errorf("%s is a %s; expected a regular file or a socket", path, kind)
	}
}
