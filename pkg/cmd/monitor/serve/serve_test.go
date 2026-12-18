package serve

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/monitor"
	"github.com/sandialabs/abox/internal/rpc"
)

func TestServeReturnsAfterShutdownRPC(t *testing.T) {
	dir := t.TempDir()

	rpcSocket := filepath.Join(dir, "rpc")
	server := monitor.NewServer(filepath.Join(dir, "vio"), rpcSocket, filepath.Join(dir, "log"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := server.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(server.Stop)

	served := make(chan struct{})
	go func() {
		serveUntilStopped(server)
		close(served)
	}()

	client, err := monitor.Dial(rpcSocket)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()
	rpcCtx, rpcCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer rpcCancel()
	if _, err := client.RPCClient().Shutdown(rpcCtx, &rpc.Empty{}); err != nil {
		t.Fatalf("Shutdown RPC: %v", err)
	}

	select {
	case <-served:
	case <-time.After(3 * time.Second):
		t.Fatal("monitor serve still running 3s after a successful Shutdown RPC; abox stop would leave it behind")
	}
}
