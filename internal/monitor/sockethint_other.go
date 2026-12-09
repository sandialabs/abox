//go:build !linux

package monitor

// connectHint is a no-op off Linux: the libvirt/qemu socket-group model does
// not apply to other backends.
func connectHint(string) string { return "" }
