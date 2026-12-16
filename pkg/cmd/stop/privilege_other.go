//go:build !linux && !darwin

package stop

import "github.com/sandialabs/abox/pkg/cmd/factory"

// configureStopPrivilege forces non-interactive privilege on platforms without a
// VM backend (e.g. Windows): there is no egress enforcement to tear down, so the
// choice is moot, and this keeps stop from ever blocking on a prompt.
// The returned func restores the previous setting.
func configureStopPrivilege(f *factory.Factory) (restore func()) {
	return f.PushNonInteractivePrivilege(true)
}
