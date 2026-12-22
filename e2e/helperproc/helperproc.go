// Package helperproc stops a privilege helper that an e2e harness started
// through sudo. It is shared by the e2e tests and the matrix runner.
package helperproc

import (
	"context"
	"os/exec"
	"regexp"
	"time"

	"github.com/sandialabs/abox/internal/rpc"
)

// Stop stops the helper serving socket, which cmd (a `sudo … privilege-helper
// --socket <socket>` process the caller has started and not yet waited for)
// launched, and waits for cmd to exit. logf, if not nil, reports a helper that
// had to be killed.
//
// Signalling cmd is not enough: it is sudo, which does not always pass a signal
// on (on AlmaLinux 9 it did not), and killing sudo then leaves the root helper
// running. So the helper itself is stopped: through its Shutdown RPC when token
// is not empty (only the helper's allowed uid may call it), and otherwise, or if
// that fails, by signalling it as root.
func Stop(cmd *exec.Cmd, socket, token string, logf func(format string, args ...any)) {
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()

	pattern := "[p]rivilege-helper --socket " + regexp.QuoteMeta(socket)
	stopped := false
	if token != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stopped = rpc.ShutdownHelper(ctx, socket, token) == nil
		cancel()
	}
	if !stopped {
		_ = exec.Command("sudo", "-n", "pkill", "-TERM", "-f", "--", pattern).Run()
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		if logf != nil {
			logf("privilege helper on %s did not exit; killing it", socket)
		}
		_ = exec.Command("sudo", "-n", "pkill", "-KILL", "-f", "--", pattern).Run()
		_ = cmd.Process.Kill()
		<-done
	}
}
