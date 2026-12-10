package netroute

// defaultDestination is how both platforms' route tools report the
// fallthrough default route's destination.
const defaultDestination = "default"

// Route describes the host route that covers an IP address.
type Route struct {
	// Destination is the route's destination as the platform reports it,
	// e.g. "192.168.106.0/24", "192.168.106.1", or "default".
	Destination string
	// Interface is the egress interface the route points at,
	// e.g. "bridge101", "utun3", "en0".
	Interface string
}

// Default reports whether the route is the fallthrough default route.
func (r Route) Default() bool { return r.Destination == defaultDestination }
