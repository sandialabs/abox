//go:build e2e && linux

package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/pkg/cmd/factory"
)

// TestHelperCrossUserRefusal talks to the real root privilege helper (the one
// TestMain starts for the runner's uid) the way a hostile or buggy client
// would: with requests that name another user's resources. The abox CLI always
// derives its own names, so no CLI-driven test can send these.
//
// Every case asserts the specific refusal, and a positive control proves the
// same connection is otherwise accepted, so a helper that rejected everything
// (or was unreachable) cannot pass. It needs no VM, base image, libvirt or
// second account.
func TestHelperCrossUserRefusal(t *testing.T) {
	socket, token := os.Getenv(factory.EnvPrivilegeSocket), os.Getenv(factory.EnvPrivilegeToken)
	if socket == "" || token == "" {
		t.Skip("no shared privilege helper (GO_TEST_SHORT set?)")
	}
	conn, err := rpc.UnixDial(socket)
	if err != nil {
		t.Fatalf("dial helper: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := rpc.NewEgressClientWithToken(conn, token)

	// The "other" uid is simply a different number: the helper derives
	// ownership arithmetically, so no such account has to exist.
	otherUID := os.Getuid() + 1
	const instance = "e2eauthz"
	ownBridge := config.GenerateBridgeName(os.Getuid(), instance)
	foreignBridge := config.GenerateBridgeName(otherUID, instance)

	req := func(bridge, inst string) *rpc.EgressReq {
		return &rpc.EgressReq{
			Bridge: bridge, Instance: inst,
			DnsPort: 45053, HttpPort: 45080, GuestDnsPort: 53, Gateway: "10.10.254.1",
		}
	}
	call := func(ctx context.Context, op string, r *rpc.EgressReq) error {
		var err error
		switch op {
		case "apply":
			_, err = client.Apply(ctx, r)
		case "remove":
			_, err = client.Remove(ctx, r)
		case "verify":
			_, err = client.Verify(ctx, r)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// This test runs against the real host. If a refusal ever regresses, the
	// helper has installed root-owned firewall rules for a bridge that is not
	// the runner's: try to take them out again, and say what to look for, since
	// a helper that wrongly accepts Apply may still (rightly) refuse Remove.
	foreignBridges := []string{foreignBridge, "abox-" + instance, "ab-0123abcd"}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		// A connection of its own: the test's is closed by the time cleanups run.
		cconn, err := rpc.UnixDial(socket)
		if err != nil {
			t.Logf("cleanup: dial helper: %v", err)
		} else {
			defer func() { _ = cconn.Close() }()
			cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
			defer ccancel()
			cclient := rpc.NewEgressClientWithToken(cconn, token)
			for _, br := range foreignBridges {
				if _, err := cclient.Remove(cctx, req(br, instance)); err != nil {
					t.Logf("cleanup: Remove for %s: %v", br, err)
				}
			}
		}
		t.Logf("if an Apply was wrongly accepted above, its rules may remain; check with: "+
			"sudo iptables-save | grep -e %s; sudo ip6tables-save | grep -e %[1]s", strings.Join(foreignBridges, " -e "))
	})

	wantRefusal := func(t *testing.T, err error, want string) {
		t.Helper()
		if err == nil {
			t.Fatalf("helper accepted the request; want a refusal containing %q", want)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("helper refused for a different reason\n got: %v\nwant substring: %q", err, want)
		}
	}

	t.Run("positive-control", func(t *testing.T) {
		// Verify on the runner's own (non-existent) bridge is authorized and
		// simply reports "not in force".
		ok, err := client.Verify(ctx, req(ownBridge, instance))
		if err != nil {
			t.Fatalf("Verify on the runner's own bridge was refused: %v", err)
		}
		if ok.GetOk() {
			t.Errorf("Verify reports rules in force for a bridge that was never set up")
		}
	})

	for _, op := range []string{"apply", "remove", "verify"} {
		t.Run("other-users-bridge/"+op, func(t *testing.T) {
			wantRefusal(t, call(ctx, op, req(foreignBridge, instance)), "is not derivable from instance")
		})
		t.Run("no-instance-name/"+op, func(t *testing.T) {
			wantRefusal(t, call(ctx, op, req(ownBridge, "")), "carries no instance name")
		})
		// Pre-v0.11 bridges were derived from the name alone, so any user can
		// compute them; the helper must not touch them for anyone.
		for _, legacy := range []string{"abox-" + instance, "ab-0123abcd"} {
			t.Run("legacy-bridge/"+op+"/"+legacy, func(t *testing.T) {
				wantRefusal(t, call(ctx, op, req(legacy, instance)), "is not derivable from instance")
			})
		}
	}

	t.Run("refused-apply-installs-nothing", func(t *testing.T) {
		for _, table := range []string{"filter", "nat", "mangle"} {
			out, err := exec.Command("sudo", "-n", "iptables", "-t", table, "-S").CombinedOutput()
			if err != nil {
				t.Skipf("cannot list iptables rules via sudo -n: %v %s", err, out)
			}
			for _, br := range foreignBridges {
				if strings.Contains(string(out), br) {
					t.Errorf("iptables %s table references %s after a refused Apply:\n%s", table, br, out)
				}
			}
		}
	})

	t.Run("wrong-token", func(t *testing.T) {
		bad := rpc.NewEgressClientWithToken(conn, strings.Repeat("0", len(token)))
		_, err := bad.Verify(ctx, req(ownBridge, instance))
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("Verify with a wrong token: got %v, want Unauthenticated", err)
		}
	})

	t.Run("storage-root/other-users-root", func(t *testing.T) {
		path := fmt.Sprintf("%s/%d", config.LibvirtImagesDir, otherUID)
		// That uid may be a real account with a storage root already; a
		// refused request must leave whatever is there exactly as it was.
		statOf := func() string {
			out, _ := exec.Command("sudo", "-n", "stat", "-c", "%u:%g %a", path).CombinedOutput()
			return strings.TrimSpace(string(out))
		}
		before := statOf()
		_, err := client.EnsureStorageRoot(ctx, &rpc.EnsureStorageRootReq{Path: path})
		wantRefusal(t, err, "not permitted")
		if after := statOf(); after != before {
			t.Errorf("%s changed after a refused request: %q -> %q", path, before, after)
		}
	})

	t.Run("storage-root/regroup", func(t *testing.T) {
		path := fmt.Sprintf("%s/%d", config.LibvirtImagesDir, os.Getuid())
		_, err := client.EnsureStorageRoot(ctx, &rpc.EnsureStorageRootReq{Path: path, Regroup: true})
		wantRefusal(t, err, "regroup is no longer supported")
	})

	t.Run("storage-root/directory-not-owned-by-caller", func(t *testing.T) {
		// A fresh root-owned directory made only for this case: if the helper
		// wrongly accepted it, nothing of value would be re-grouped.
		// mktemp, not a fixed name: another account could pre-create a fixed
		// /tmp path and turn this case into a skip.
		out, err := exec.Command("sudo", "-n", "mktemp", "-d", "/tmp/abox-e2e-rootdir-XXXXXX").Output()
		if err != nil {
			t.Skipf("cannot create a root-owned directory via sudo -n: %v", err)
		}
		dir := strings.TrimSpace(string(out))
		if out, err := exec.Command("sudo", "-n", "chmod", "0755", dir).CombinedOutput(); err != nil {
			t.Fatalf("chmod %s: %v %s", dir, err, out)
		}
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "rmdir", dir).Run() })
		_, err = client.EnsureStorageRoot(ctx, &rpc.EnsureStorageRootReq{Path: dir})
		if err != nil && strings.Contains(err.Error(), "could not determine the QEMU runtime group") {
			t.Skipf("no QEMU group on this host, so the helper stops before the ownership check: %v", err)
		}
		wantRefusal(t, err, "not the caller")
		if out, _ := exec.Command("stat", "-c", "%u:%g %a", dir).Output(); strings.TrimSpace(string(out)) != "0:0 755" {
			t.Errorf("%s was modified by a refused request: now %s", dir, strings.TrimSpace(string(out)))
		}
	})
}
