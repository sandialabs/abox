package monitor

import (
	"testing"

	"github.com/sandialabs/abox/internal/rpc"
)

func TestConnectionState(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name   string
		status *rpc.MonitorStatus
		want   ConnState
	}{
		{"nil status", nil, ConnUnknown},
		{"field absent (old daemon)", &rpc.MonitorStatus{}, ConnUnknown},
		{"connected", &rpc.MonitorStatus{Connected: &yes}, ConnConnected},
		{"disconnected", &rpc.MonitorStatus{Connected: &no, LastConnectError: "permission denied"}, ConnDisconnected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ConnectionState(tt.status); got != tt.want {
				t.Errorf("ConnectionState() = %v, want %v", got, tt.want)
			}
		})
	}
}
