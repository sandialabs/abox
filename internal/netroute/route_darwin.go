//go:build darwin

package netroute

import (
	"fmt"
	"strings"
)

// RouteForIP returns the route the host would use to reach ip, including the
// egress interface. Unlike SubnetRouted it is not a boolean conflict probe:
// diagnostic callers use it to tell a healthy bridge-owned route from one
// claimed by a VPN tunnel or the physical LAN. Bounded by probeTimeout.
func RouteForIP(ip string) (Route, error) {
	out, err := runProbe("route", "-n", "get", "-inet", ip)
	if err != nil {
		return Route{}, fmt.Errorf("route probe for %s failed: %w", ip, err)
	}
	return parseDarwinRoute(out)
}

// parseDarwinRoute extracts the destination and interface from `route -n get`
// output, which reports one resolved route as "key: value" lines.
func parseDarwinRoute(out string) (Route, error) {
	var r Route
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "destination:"); ok {
			r.Destination = strings.TrimSpace(rest)
		} else if rest, ok := strings.CutPrefix(line, "interface:"); ok {
			r.Interface = strings.TrimSpace(rest)
		}
	}
	if r.Destination == "" {
		return Route{}, fmt.Errorf("no destination in route output")
	}
	return r, nil
}
