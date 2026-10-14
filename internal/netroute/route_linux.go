//go:build linux

package netroute

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// RouteForIP returns the route the host would use to reach ip, including the
// egress interface. Unlike SubnetRouted it is not a boolean conflict probe:
// diagnostic callers use it to tell a healthy bridge-owned route from one
// claimed by a VPN tunnel or the physical LAN. Bounded by probeTimeout.
//
// Linux currently has no caller (the vfkit diagnostics on darwin are the only
// consumer); this implementation exists for API symmetry. Caveat for a future
// Linux caller: `ip route show match` consults only the main table, so a
// policy-routed VPN (WireGuard fwmark + ip rule) is invisible here — `ip route
// get` reflects the kernel's real decision but does not report the route's
// destination prefix.
func RouteForIP(ip string) (Route, error) {
	out, err := runProbe("ip", "-o", "route", "show", "match", ip)
	if err != nil {
		return Route{}, fmt.Errorf("route probe for %s failed: %w", ip, err)
	}
	return parseLinuxRoute(out)
}

// parseLinuxRoute extracts the most specific route from `ip -o route show match`
// output: one route per line, destination first, interface after "dev". The
// longest prefix wins, mirroring kernel route selection — comparing only
// default-vs-specific would let a VPN's /16 split-include shadow the bridge's
// /24. iproute2's ordering is undocumented, so every line is compared.
func parseLinuxRoute(out string) (Route, error) {
	var r Route
	bestLen := -2 // below prefixLen's minimum so the first candidate always wins
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		// Non-unicast routes print their type before the destination
		// ("blackhole 192.0.2.0/24 ..."), the exact shape a VPN kill-switch
		// leaves behind; without stripping it the type word would parse as a
		// bare host destination and outrank every real route.
		if len(fields) > 0 && routeTypeKeywords[fields[0]] {
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		cand := Route{Destination: fields[0]}
		for i := 1; i < len(fields)-1; i++ {
			if fields[i] == "dev" {
				cand.Interface = fields[i+1]
				break
			}
		}
		if l := prefixLen(cand.Destination); l > bestLen {
			r, bestLen = cand, l
		}
	}
	if r.Destination == "" {
		return Route{}, errors.New("no matching route")
	}
	return r, nil
}

// routeTypeKeywords are the iproute2 route types that prefix the destination
// in `ip route show` output (unicast, the common case, prints no type).
var routeTypeKeywords = map[string]bool{
	"unicast": true, "local": true, "broadcast": true, "multicast": true,
	"throw": true, "unreachable": true, "prohibit": true, "blackhole": true,
	"anycast": true, "nat": true,
}

// prefixLen ranks a route destination's specificity: "default" is -1, a bare
// host address is 32, "a.b.c.d/nn" is nn. Unparseable suffixes rank like
// default so a well-formed route always beats them.
func prefixLen(dest string) int {
	if dest == defaultDestination {
		return -1
	}
	_, after, found := strings.Cut(dest, "/")
	if !found {
		return 32
	}
	n, err := strconv.Atoi(after)
	if err != nil {
		return -1
	}
	return n
}
