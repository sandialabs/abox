//go:build linux

package monitor

import "github.com/sandialabs/abox/internal/privilege"

// connectHint explains a permission-denied connect to the virtio-serial socket.
// On qemu:///system hosts libvirt creates the socket owned by a qemu group; if
// the invoking user is not a member, connect() fails with EACCES and no events
// are ever captured. Returns the shared group/usermod hint, or "" when the
// socket is inaccessible for some other reason.
func connectHint(socketPath string) string {
	access, err := privilege.CheckSocketGroupAccess(socketPath)
	if err != nil || access.IsMember {
		return ""
	}
	return access.Hint()
}
