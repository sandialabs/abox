//go:build linux

package netroute

import (
	"errors"
	"testing"
)

func TestParseLinuxRoute(t *testing.T) {
	cases := []struct {
		name    string
		out     string
		want    Route
		wantErr bool
	}{
		{
			name: "VPN specific route",
			out:  "192.168.128.0/24 via 10.79.128.1 dev utun4 \n",
			want: Route{Destination: "192.168.128.0/24", Interface: "utun4"},
		},
		{
			name: "connected bridge route",
			out:  "192.168.130.0/24 dev virbr1 proto kernel scope link src 192.168.130.1 \n",
			want: Route{Destination: "192.168.130.0/24", Interface: "virbr1"},
		},
		{
			name: "default-only match",
			out:  "default via 192.168.1.1 dev eth0\n",
			want: Route{Destination: "default", Interface: "eth0"},
		},
		{
			name: "specific wins over default regardless of order",
			out:  "default via 192.168.1.1 dev eth0\n192.168.128.0/24 via 10.79.128.1 dev utun4\n",
			want: Route{Destination: "192.168.128.0/24", Interface: "utun4"},
		},
		{
			name: "longest prefix wins when a VPN split-include covers the subnet",
			out:  "192.168.0.0/16 via 10.79.128.1 dev tun0\n192.168.130.0/24 dev virbr1 proto kernel scope link src 192.168.130.1\n",
			want: Route{Destination: "192.168.130.0/24", Interface: "virbr1"},
		},
		{
			name: "longest prefix wins regardless of order",
			out:  "192.168.130.0/24 dev virbr1 proto kernel scope link src 192.168.130.1\n192.168.0.0/16 via 10.79.128.1 dev tun0\n",
			want: Route{Destination: "192.168.130.0/24", Interface: "virbr1"},
		},
		{
			name: "bare host route beats a covering /24",
			out:  "192.168.130.0/24 dev virbr1 proto kernel\n192.168.130.1 via 10.79.128.1 dev tun0\n",
			want: Route{Destination: "192.168.130.1", Interface: "tun0"},
		},
		{
			name: "kill-switch blackhole route parses as its real prefix",
			out:  "blackhole 192.168.130.0/24 scope link\ndefault via 192.168.1.1 dev eth0\n",
			want: Route{Destination: "192.168.130.0/24", Interface: ""},
		},
		{
			name: "unreachable type word does not outrank a real route",
			out:  "unreachable 192.168.0.0/16\n192.168.130.0/24 dev virbr1 proto kernel\n",
			want: Route{Destination: "192.168.130.0/24", Interface: "virbr1"},
		},
		{
			name:    "empty output",
			out:     "",
			wantErr: true,
		},
		{
			name:    "whitespace only",
			out:     "   \n\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseLinuxRoute(tc.out)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseLinuxRoute(%q) = %+v, want error", tc.out, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseLinuxRoute(%q) error: %v", tc.out, err)
			}
			if got != tc.want {
				t.Fatalf("parseLinuxRoute(%q) = %+v, want %+v", tc.out, got, tc.want)
			}
		})
	}
}

func TestRouteForIP_ProbeError(t *testing.T) {
	orig := runProbe
	t.Cleanup(func() { runProbe = orig })

	runProbe = func(string, ...string) (string, error) { return "", errors.New("boom") }
	if _, err := RouteForIP("192.168.128.1"); err == nil {
		t.Error("RouteForIP should surface probe errors (diagnostic callers must not fail open)")
	}

	runProbe = func(string, ...string) (string, error) {
		return "192.168.128.0/24 via 10.79.128.1 dev utun4\n", nil
	}
	route, err := RouteForIP("192.168.128.1")
	if err != nil {
		t.Fatalf("RouteForIP error: %v", err)
	}
	if route.Interface != "utun4" || route.Default() {
		t.Fatalf("RouteForIP = %+v, want utun4 non-default", route)
	}
}
