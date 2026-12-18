package monitor

import "github.com/sandialabs/abox/internal/rpc"

// ConnState is the monitor daemon's virtio-serial connection state as reported
// by its Status RPC.
type ConnState int

const (
	// ConnUnknown means the daemon predates the connected field (it was started
	// by an older abox), so the connection state cannot be determined.
	ConnUnknown ConnState = iota
	// ConnConnected means the daemon is reading from the virtio-serial socket.
	ConnConnected
	// ConnDisconnected means the daemon is running but not connected to the
	// virtio-serial socket; see the status's LastConnectError for the cause.
	ConnDisconnected
)

// ConnectionState classifies a Status reply. It is shared by `abox monitor
// status` and `abox doctor` so both report the same verdict for the same daemon.
func ConnectionState(status *rpc.MonitorStatus) ConnState {
	switch {
	case status == nil || status.Connected == nil:
		return ConnUnknown
	case *status.Connected:
		return ConnConnected
	default:
		return ConnDisconnected
	}
}
