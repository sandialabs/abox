//go:build !windows

package monitor

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Status must surface the virtio-serial connection state so a running daemon
// that silently captures zero events (e.g. socket permission denied) is
// diagnosable via `abox monitor status`.
func TestStatusReportsConnectionState(t *testing.T) {
	s := NewServer("/nonexistent/monitor.sock", "/nonexistent/rpc.sock", "/nonexistent/monitor.log")

	resp, err := s.Status(context.Background(), nil)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	// The field must always be present (optional in proto only so OLD daemons
	// read as unknown); a fresh daemon explicitly reports not-connected.
	if resp.Connected == nil {
		t.Fatal("Status omitted the connected field")
	}
	if *resp.Connected {
		t.Error("fresh server reports connected")
	}

	s.recordConnectError(errors.New("connect: permission denied"))
	resp, _ = s.Status(context.Background(), nil)
	if resp.GetConnected() || resp.LastConnectError != "connect: permission denied" {
		t.Errorf("after connect failure: connected=%v lastErr=%q", resp.GetConnected(), resp.LastConnectError)
	}

	s.setConnected(true)
	resp, _ = s.Status(context.Background(), nil)
	if !resp.GetConnected() {
		t.Error("after connect: not reported connected")
	}
	if resp.LastConnectError != "" {
		t.Errorf("successful connect must clear last error, got %q", resp.LastConnectError)
	}

	s.setConnected(false)
	resp, _ = s.Status(context.Background(), nil)
	if resp.GetConnected() {
		t.Error("after disconnect: still reported connected")
	}
}

// ConnectWithRetry must report each failed attempt through onError so the
// daemon can expose the cause (the pre-fix behavior retried forever at DEBUG
// with the error invisible).
func TestConnectWithRetryReportsErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "monitor.sock")

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	var got []error
	_, err := ConnectWithRetry(ctx, missing, 10*time.Millisecond, func(e error) { got = append(got, e) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	if len(got) == 0 {
		t.Fatal("onError was never invoked for a missing socket")
	}
	if !errors.Is(got[0], os.ErrNotExist) {
		t.Errorf("expected not-exist error, got %v", got[0])
	}
}

// A permission-denied socket must surface os.ErrPermission through onError
// (the EACCES case: libvirt-created socket owned by a qemu group the invoking
// user is not in).
func TestConnectWithRetryPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root bypasses socket permission checks")
	}

	sock := filepath.Join(t.TempDir(), "monitor.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = l.Close() }()
	if err := os.Chmod(sock, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// Non-root can still bypass mode bits with CAP_DAC_OVERRIDE (common in CI
	// containers); skip rather than fail when permissions are not enforced.
	if c, err := net.Dial("unix", sock); err == nil {
		_ = c.Close()
		t.Skip("environment does not enforce socket permissions (CAP_DAC_OVERRIDE?)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	var got []error
	_, err = ConnectWithRetry(ctx, sock, 10*time.Millisecond, func(e error) { got = append(got, e) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	if len(got) == 0 {
		t.Fatal("onError was never invoked for a permission-denied socket")
	}
	if !errors.Is(got[0], os.ErrPermission) {
		t.Errorf("expected permission error, got %v", got[0])
	}
}
