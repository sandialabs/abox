package sshutil

import (
	"net/netip"
	"testing"
)

func TestTCPProbeCommand(t *testing.T) {
	got := TCPProbeCommand(netip.MustParseAddr("10.10.12.1"), 53)
	want := "timeout 3 bash -c 'exec 3<>/dev/tcp/10.10.12.1/53'"
	if got != want {
		t.Errorf("TCPProbeCommand = %q, want %q", got, want)
	}
}
