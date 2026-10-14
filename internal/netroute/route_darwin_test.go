//go:build darwin

package netroute

import "testing"

func TestParseDarwinRoute(t *testing.T) {
	cases := []struct {
		name    string
		out     string
		want    Route
		wantErr bool
	}{
		{
			name: "bridge-connected route",
			out: `   route to: 192.168.130.1
destination: 192.168.130.0
       mask: 255.255.255.0
  interface: bridge101
      flags: <UP,DONE,CLONING>
`,
			want: Route{Destination: "192.168.130.0", Interface: "bridge101"},
		},
		{
			name: "full-tunnel VPN covering route",
			out: `   route to: 192.168.130.1
destination: 128.0.0.0
       mask: 128.0.0.0
    gateway: 10.79.128.1
  interface: utun3
`,
			want: Route{Destination: "128.0.0.0", Interface: "utun3"},
		},
		{
			name: "default route",
			out: `   route to: 192.168.200.1
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
`,
			want: Route{Destination: "default", Interface: "en0"},
		},
		{
			name:    "no destination line",
			out:     "route: writing to routing socket: not in table\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseDarwinRoute(tc.out)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseDarwinRoute(%q) = %+v, want error", tc.out, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseDarwinRoute(%q) error: %v", tc.out, err)
			}
			if got != tc.want {
				t.Fatalf("parseDarwinRoute(%q) = %+v, want %+v", tc.out, got, tc.want)
			}
		})
	}
}
