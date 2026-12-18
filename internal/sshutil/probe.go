package sshutil

import (
	"fmt"
	"net/netip"
)

// TCPProbeCommand renders a guest-side TCP connect probe to addr:port for
// running over SSH as a single remote command string. It exits 0 on an
// established handshake and non-zero on refusal or on a drop (the 3s timeout
// kills it, exit 124).
//
// It uses bash's /dev/tcp builtin rather than nc or python3 because bash is the
// login shell on every supported guest image, while nc is absent from the
// Debian and AlmaLinux cloud images and python3 from almalinux-8. Taking a
// netip.Addr keeps arbitrary text out of the remote shell string.
func TCPProbeCommand(addr netip.Addr, port uint16) string {
	return fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%d'", addr, port)
}
