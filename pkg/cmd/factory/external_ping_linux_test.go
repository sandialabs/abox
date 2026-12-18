//go:build linux

package factory

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"

	"github.com/sandialabs/abox/internal/privilege"
	"github.com/sandialabs/abox/internal/rpc"
)

// fakePingServer answers Ping with a fixed reply body, like a privilege helper
// built from some (possibly different) version of abox.
type fakePingServer struct {
	rpc.UnimplementedEgressServer
	reply string
}

func (s *fakePingServer) Ping(context.Context, *rpc.Empty) (*rpc.StringMsg, error) {
	return &rpc.StringMsg{Message: s.reply}, nil
}

// startFakeHelper serves fakePingServer on a socket inside a private
// XDG_RUNTIME_DIR, which is where validateExternalSocketPath requires it.
func startFakeHelper(t *testing.T, reply string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", dir)

	sock := filepath.Join(dir, "helper.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	rpc.RegisterEgressServer(srv, &fakePingServer{reply: reply})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return sock
}

// TestPingExternalHelper_VersionCheck pins that the diagnostic ping applies the
// same version check as adopting the helper: doctor must not report healthy a
// helper that real use (connectExternalHelper) would refuse.
func TestPingExternalHelper_VersionCheck(t *testing.T) {
	t.Run("matching version (abbreviated commit)", func(t *testing.T) {
		setCLIVersion(t, "v1.2.3", "abc1234def5678")
		sock := startFakeHelper(t, "pong v1.2.3 abc1234")
		if err := PingExternalHelper(sock, "tok"); err != nil {
			t.Fatalf("PingExternalHelper() = %v, want nil", err)
		}
	})
	t.Run("release mismatch fails", func(t *testing.T) {
		setCLIVersion(t, "v1.2.3", "abc1234")
		sock := startFakeHelper(t, "pong v9.9.9 deadbeef")
		err := PingExternalHelper(sock, "tok")
		if err == nil {
			t.Fatal("PingExternalHelper() = nil, want a version-mismatch error")
		}
		if _, dev := errors.AsType[*privilege.HelperVersionWarning](err); dev {
			t.Fatalf("release CLI mismatch returned a dev warning: %v", err)
		}
	})
	t.Run("dev skew is a warning", func(t *testing.T) {
		setCLIVersion(t, "v1.2.3-4-gabc1234", "abc1234")
		sock := startFakeHelper(t, "pong v1.2.3 def5678")
		err := PingExternalHelper(sock, "tok")
		if _, dev := errors.AsType[*privilege.HelperVersionWarning](err); !dev {
			t.Fatalf("PingExternalHelper() = %v, want *HelperVersionWarning", err)
		}
	})
}
