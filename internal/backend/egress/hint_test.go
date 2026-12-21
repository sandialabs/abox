package egress

import (
	"errors"
	"strings"
	"testing"
)

func TestWrapApplyError(t *testing.T) {
	if WrapApplyError("x", nil) != nil {
		t.Error("nil error was wrapped")
	}
	plain := errors.New("iptables NAT failed: permission denied")
	if got := WrapApplyError("failed to install host egress rules", plain); !errors.Is(got, plain) ||
		strings.Contains(got.Error(), "kernel-modules-extra") {
		t.Errorf("unexpected wrap of an unrelated error: %v", got)
	}
	// As reported by iptables 1.8.11 on AlmaLinux 10 without kernel-modules-extra.
	mod := errors.New("rpc error: code = Unknown desc = iptables NAT failed: Warning: Extension udp revision 0 not supported, missing kernel module?\n" +
		"iptables v1.8.11 (nf_tables):  RULE_APPEND failed (No such file or directory): rule in chain PREROUTING")
	got := WrapApplyError("failed to install host egress rules", mod)
	if !errors.Is(got, mod) {
		t.Error("the original error is not wrapped")
	}
	if !strings.Contains(got.Error(), "kernel-modules-extra") {
		t.Errorf("no hint for a missing xtables module: %v", got)
	}
	// As iptables-legacy reports a table whose module is not available; the
	// helper passes the command's output through.
	table := errors.New("rpc error: code = Unknown desc = iptables create mangle INPUT chain failed: " +
		"iptables v1.8.9 (legacy): can't initialize iptables table `mangle': Table does not exist (do you need to insmod?)\n" +
		"Perhaps iptables or your kernel needs to be upgraded.: exit status 3")
	if got := WrapApplyError("failed to install host egress rules", table); !errors.Is(got, table) ||
		!strings.Contains(got.Error(), "could not load a kernel module") {
		t.Errorf("no hint for a missing table module: %v", got)
	}
}
