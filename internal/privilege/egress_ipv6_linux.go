//go:build linux

package privilege

import (
	"errors"
	"os"
	"strings"

	"github.com/sandialabs/abox/internal/logging"
)

// IPv6 default-deny.
//
// The IPv4 egress path (egress_linux.go) is blind to IPv6: `<all/>` nwfilter
// rules and every iptables rule match IPv4 only, so a guest that self-assigns a
// link-local fe80:: address on the host-only bridge could reach host services
// over IPv6. abox has no IPv6 use case (guests are statically IPv4-addressed via
// cloud-init, no uplink/RA), so the bridge's chains are installed for IPv6 too
// as a pure default-deny: an ESTABLISHED,RELATED pass (so any return traffic
// survives) followed by a terminal DROP, with no port accepts.
//
// The chains, their names and their lifecycle are those of the IPv4 path (see
// bridgeChains and chainRules); only the commands differ. ip6tables has its own
// rule namespace, so reusing the chain names is safe.

// ipv6Enabled reports whether the host kernel has an active IPv6 stack, by
// checking /proc/net/if_inet6 (present and non-empty when IPv6 is enabled).
// Used to decide whether a missing ip6tables binary is fatal: if IPv6 is live
// but ip6tables is absent, abox cannot enforce the IPv6 deny and must fail
// closed rather than silently leave IPv6 unfiltered. It is a package var so
// tests can force the enabled/disabled decision.
var ipv6Enabled = func() bool {
	data, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		// No /proc/net/if_inet6 => IPv6 disabled/absent in the kernel.
		return false
	}
	return len(strings.TrimSpace(string(data))) > 0
}

// ensureIPv6Denied installs the bridge's chains for IPv6. Called from Apply
// after the IPv4 rules are in place.
//
// Fail-closed contract: if ip6tables is unavailable we only proceed to skip when
// the kernel has no IPv6 stack at all; if IPv6 is enabled and ip6tables is
// missing we return an error so Apply aborts (and rolls back) rather than
// leaving IPv6 unfiltered under a running guest.
func (s *EgressServer) ensureIPv6Denied(r *ruleParams) error {
	if ip6tablesPath() == "" {
		if ipv6Enabled() {
			return errors.New("ip6tables not found but the host has an active IPv6 stack; " +
				"install ip6tables (or disable IPv6) so abox can enforce the IPv6 default-deny")
		}
		logging.Audit("privilege-helper.egress", "warning",
			"ip6tables not found and IPv6 disabled on host; skipping IPv6 default-deny", "bridge", r.bridge)
		return nil
	}
	return buildChains(familyV6(), r, true)
}

// flushV6Chains removes the bridge's IPv6 chains and the jumps to them.
// Idempotent; a missing chain or jump is treated as done (see flushChains).
//
// When ip6tables is unavailable at teardown we cannot flush. If ip6tables was
// also absent at Apply, nothing was installed and this is genuinely a no-op — but
// if ip6tables was present at Apply and later removed from the host, the bridge's
// IPv6 chains are now orphaned and we cannot clean them up. We audit a warning in
// that case rather than silently reporting success, so the residual rules are at
// least discoverable. (We can't distinguish the two cases here, so warn whenever
// the host still shows a live IPv6 stack, where orphaned rules would matter.)
func (s *EgressServer) flushV6Chains(r *ruleParams) error {
	if ip6tablesPath() == "" {
		if ipv6Enabled() {
			logging.Audit("privilege-helper.egress", "warning",
				"ip6tables unavailable at teardown; any IPv6 default-deny chains previously installed for the bridge could not be removed and may be orphaned",
				"bridge", r.bridge)
		}
		return nil
	}
	return flushChains(familyV6(), r.bridge)
}

// ipv6Applied reports whether the bridge's IPv6 chains are complete. When
// ip6tables is unavailable it returns true iff IPv6 is also disabled on the
// host (i.e. the fail-closed skip in ensureIPv6Denied was legitimately taken),
// so Verify/alreadyApplied stay consistent with what Apply installed.
func (s *EgressServer) ipv6Applied(r *ruleParams) bool {
	if ip6tablesPath() == "" {
		return !ipv6Enabled()
	}
	return chainsApplied(familyV6(), r, true)
}
