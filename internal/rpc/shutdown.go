package rpc

import (
	"context"
	"errors"
	"fmt"
)

// ShutdownHelper asks the privilege helper listening on socket to exit. The
// helper registers the Egress service on Linux and the Pf service on macOS;
// both have a Shutdown method, so each is tried.
//
// This is how a caller that started the helper through sudo should stop it. A
// signal has to go to sudo, which does not always pass it on (it was not
// passed on under AlmaLinux 9's sudo when sent by the process that started
// it), and killing sudo then leaves the helper running as root.
//
// Its callers today are the e2e harnesses (see e2e/helperproc).
func ShutdownHelper(ctx context.Context, socket, token string) error {
	conn, err := UnixDialContext(ctx, socket)
	if err != nil {
		return fmt.Errorf("dial helper: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_, err = NewEgressClientWithToken(conn, token).Shutdown(ctx, &Empty{})
	if err == nil {
		return nil
	}
	_, perr := NewPfClientWithToken(conn, token).Shutdown(ctx, &Empty{})
	if perr == nil {
		return nil
	}
	return fmt.Errorf("helper shutdown: %w", errors.Join(err, perr))
}
