//go:build darwin

package vfkit

import (
	"errors"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/netroute"
)

func TestVMProcessDiagnostic(t *testing.T) {
	cases := []struct {
		name                    string
		vfkitAlive, helperAlive bool
		stalePID                bool
		logTail                 string
		want                    backend.DiagSeverity
		wantDetail              string
	}{
		{
			name: "both running", vfkitAlive: true, helperAlive: true,
			want: backend.DiagOK,
		},
		{
			name: "orphaned helper", vfkitAlive: false, helperAlive: true,
			want: backend.DiagFail, wantDetail: "orphaned helper",
		},
		{
			name: "helper dead under live vfkit", vfkitAlive: true, helperAlive: false,
			want: backend.DiagFail, wantDetail: "no network",
		},
		{
			name: "crashed with log tail", stalePID: true, logTail: "panic: boom",
			want: backend.DiagFail, wantDetail: "panic: boom",
		},
		{
			name: "crashed without log tail", stalePID: true,
			want: backend.DiagFail, wantDetail: "stale vfkit PID file",
		},
		{
			name: "cleanly stopped",
			want: backend.DiagSkip,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := vmProcessDiagnostic(tc.vfkitAlive, tc.helperAlive, tc.stalePID, tc.logTail, "dev")
			if d.Severity != tc.want {
				t.Errorf("severity = %v, want %v (%+v)", d.Severity, tc.want, d)
			}
			if !strings.Contains(d.Details, tc.wantDetail) {
				t.Errorf("Details = %q, want it to contain %q", d.Details, tc.wantDetail)
			}
			if tc.want == backend.DiagFail && d.Hint == "" {
				t.Error("failures must carry an actionable hint")
			}
		})
	}
}

func TestHostRouteDiagnostic(t *testing.T) {
	errNoBridge := errors.New("no bridge interface")

	t.Run("healthy bridge route", func(t *testing.T) {
		d := hostRouteDiagnostic("192.168.130.1", "bridge101", nil, netroute.Route{}, nil, "bridge101", "dev")
		if d.Severity != backend.DiagOK || d.Details != "bridge101" {
			t.Errorf("got %+v, want OK bridge101", d)
		}
	})

	t.Run("recorded bridge drift fails (pf IPv6 block no longer applies)", func(t *testing.T) {
		d := hostRouteDiagnostic("192.168.130.1", "bridge102", nil, netroute.Route{}, nil, "bridge101", "dev")
		if d.Severity != backend.DiagFail {
			t.Fatalf("severity = %v, want fail (%+v)", d.Severity, d)
		}
		if !strings.Contains(d.Details, "bridge102") || !strings.Contains(d.Details, "bridge101") {
			t.Errorf("Details = %q, want both bridges named", d.Details)
		}
		if d.Hint == "" {
			t.Error("failures must carry an actionable hint")
		}
	})

	t.Run("no recorded bridge is plain OK", func(t *testing.T) {
		d := hostRouteDiagnostic("192.168.130.1", "bridge101", nil, netroute.Route{}, nil, "", "dev")
		if d.Severity != backend.DiagOK {
			t.Errorf("got %+v, want OK", d)
		}
	})

	t.Run("no route at all fails", func(t *testing.T) {
		d := hostRouteDiagnostic("192.168.130.1", "", errNoBridge, netroute.Route{}, errors.New("no matching route"), "", "dev")
		if d.Severity != backend.DiagFail {
			t.Fatalf("severity = %v, want fail (%+v)", d.Severity, d)
		}
	})

	t.Run("VPN-stolen subnet names the tunnel", func(t *testing.T) {
		route := netroute.Route{Destination: "128.0.0.0", Interface: "utun3"}
		d := hostRouteDiagnostic("192.168.130.1", "", errNoBridge, route, nil, "", "dev")
		if d.Severity != backend.DiagFail {
			t.Fatalf("severity = %v, want fail (%+v)", d.Severity, d)
		}
		for _, want := range []string{"utun3", "VPN claims this subnet"} {
			if !strings.Contains(d.Details, want) {
				t.Errorf("Details = %q, want it to contain %q", d.Details, want)
			}
		}
	})

	t.Run("non-VPN covering route still fails", func(t *testing.T) {
		route := netroute.Route{Destination: "default", Interface: "en0"}
		d := hostRouteDiagnostic("192.168.130.1", "", errNoBridge, route, nil, "", "dev")
		if d.Severity != backend.DiagFail {
			t.Fatalf("severity = %v, want fail (%+v)", d.Severity, d)
		}
		if !strings.Contains(d.Details, "en0") || strings.Contains(d.Details, "VPN claims") {
			t.Errorf("Details = %q, want en0 named without the VPN callout", d.Details)
		}
	})
}

func TestGuestRouteDiagnostic(t *testing.T) {
	ok := backend.Diagnostic{Name: diagNameHostRoute, Severity: backend.DiagOK, Details: "bridge101"}

	t.Run("guest routed via the bridge stays OK", func(t *testing.T) {
		route := netroute.Route{Destination: "192.168.130.0/24", Interface: "bridge101"}
		if d := guestRouteDiagnostic(ok, "192.168.130.2", route, nil, "dev"); d.Severity != backend.DiagOK {
			t.Errorf("got %+v, want OK", d)
		}
	})

	t.Run("more specific VPN route over the guest fails", func(t *testing.T) {
		route := netroute.Route{Destination: "192.168.130.0/25", Interface: "utun4"}
		d := guestRouteDiagnostic(ok, "192.168.130.2", route, nil, "dev")
		if d.Severity != backend.DiagFail {
			t.Fatalf("severity = %v, want fail (%+v)", d.Severity, d)
		}
		for _, want := range []string{"utun4", "bridge101", "VPN"} {
			if !strings.Contains(d.Details, want) {
				t.Errorf("Details = %q, want it to contain %q", d.Details, want)
			}
		}
		if d.Hint == "" {
			t.Error("failures must carry an actionable hint")
		}
	})

	t.Run("lookup failure degrades to warn", func(t *testing.T) {
		d := guestRouteDiagnostic(ok, "192.168.130.2", netroute.Route{}, errors.New("boom"), "dev")
		if d.Severity != backend.DiagWarn || !strings.Contains(d.Details, "could not verify") {
			t.Errorf("got %+v, want a warn noting the unverified route", d)
		}
	})

	t.Run("non-OK input is passed through", func(t *testing.T) {
		failed := backend.Diagnostic{Name: diagNameHostRoute, Severity: backend.DiagFail, Details: "x"}
		route := netroute.Route{Interface: "utun4"}
		if d := guestRouteDiagnostic(failed, "192.168.130.2", route, nil, "dev"); d != failed {
			t.Errorf("got %+v, want unchanged", d)
		}
	})
}
