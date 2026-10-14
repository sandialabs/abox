//go:build !darwin && !linux

package netroute

import "errors"

// RouteForIP has no route prober on this platform.
func RouteForIP(_ string) (Route, error) {
	return Route{}, errors.New("route lookup not supported on this platform")
}
