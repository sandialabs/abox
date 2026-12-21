package egress

import (
	"fmt"
	"slices"
	"strings"
)

// xtablesModuleHints are what iptables prints when the kernel side of something
// it needs cannot be loaded: a match or target extension (the nf_tables
// variant), or a whole table such as mangle (the legacy variant).
var xtablesModuleHints = []string{"missing kernel module?", "do you need to insmod?"}

// WrapApplyError wraps a failure to install the host egress rules. When the
// failure is iptables reporting that the kernel lacks an extension it needs,
// the message says so and where to look. (Seen on AlmaLinux 10, where the
// modules are believed to be in kernel-modules-extra; not confirmed.)
func WrapApplyError(what string, err error) error {
	if err == nil {
		return nil
	}
	if slices.ContainsFunc(xtablesModuleHints, func(h string) bool { return strings.Contains(err.Error(), h) }) {
		return fmt.Errorf("%s: %w\n"+
			"iptables could not load a kernel module it needs. Check that the modules for the running kernel "+
			"are installed (after a kernel update, reboot first); on RHEL 10-family distributions they may be "+
			"in the kernel-modules-extra package", what, err)
	}
	return fmt.Errorf("%s: %w", what, err)
}
