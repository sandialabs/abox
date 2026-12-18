//go:build linux

package stop

import "github.com/sandialabs/abox/pkg/cmd/factory"

// configureStopPrivilege gates privilege on the TTY on Linux, for the duration
// of one stop (the returned func restores the previous setting, so a shared
// Factory — e.g. restart's stop-then-start — is not left non-interactive).
//
// The non-interactive escalation paths (setuid helper, root, external helper via
// ABOX_PRIVILEGE_SOCKET, or an already-running helper) flush the host iptables
// rules silently. Users with only sudo/pkexec get a single prompt on an
// interactive stop (acquired up front by PreauthorizeEgress), so rules are not
// left behind. A non-TTY run (CI/scripts/pipes) stays best-effort and never
// prompts: leftover rules on a stopped VM are inert and are flushed by the next
// start or by remove.
func configureStopPrivilege(f *factory.Factory) (restore func()) {
	return f.PushNonInteractivePrivilegeFromTTY()
}
