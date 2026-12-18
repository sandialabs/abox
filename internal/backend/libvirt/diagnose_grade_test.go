//go:build linux

package libvirt

import (
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/privilege"
	"github.com/sandialabs/abox/internal/rpc"
)

func TestDiagnoseLibvirtGroup(t *testing.T) {
	tests := []struct {
		name      string
		inGroup   bool
		reachable bool
		want      backend.DiagSeverity
	}{
		{"member", true, true, backend.DiagOK},
		{"member, libvirtd down", true, false, backend.DiagOK},
		{"not member but reachable (polkit/root)", false, true, backend.DiagWarn},
		{"not member and unreachable", false, false, backend.DiagFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := diagnoseLibvirtGroup(tt.inGroup, tt.reachable)
			if d.Severity != tt.want {
				t.Errorf("severity = %v, want %v (details %q)", d.Severity, tt.want, d.Details)
			}
			if d.Severity != backend.DiagOK && d.Hint == "" {
				t.Error("non-OK result must carry a hint")
			}
		})
	}
}

func TestGradeKVM(t *testing.T) {
	tests := []struct {
		name           string
		exists         bool
		userAccessible bool
		want           backend.DiagSeverity
	}{
		{"missing", false, false, backend.DiagFail},
		{"present and accessible", true, true, backend.DiagOK},
		// qemu:///system opens /dev/kvm as libvirt's qemu user, so the invoking
		// user lacking access must not fail doctor on a healthy host.
		{"present but not accessible to user", true, false, backend.DiagOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := gradeKVM(tt.exists, tt.userAccessible)
			if d.Severity != tt.want {
				t.Errorf("severity = %v, want %v (details %q)", d.Severity, tt.want, d.Details)
			}
			if d.Severity == backend.DiagFail && d.Hint == "" {
				t.Error("failing result must carry a hint")
			}
			if tt.exists && !tt.userAccessible && d.Details == "" {
				t.Error("inaccessible-to-user result should explain why it still passes")
			}
		})
	}
}

func TestMonitorStatusDiagnostic(t *testing.T) {
	yes, no := true, false
	paths := &config.Paths{MonitorSocket: "/run/abox/dev/monitor.sock", MonitorServiceLog: "/logs/monitor-service.log"}
	member := &privilege.SocketGroupAccess{Group: "kvm", IsMember: true}
	foreign := &privilege.SocketGroupAccess{Group: "libvirt-qemu", IsMember: false}

	tests := []struct {
		name        string
		status      *rpc.MonitorStatus
		access      *privilege.SocketGroupAccess
		want        backend.DiagSeverity
		wantDetails string
		wantHint    string
	}{
		{
			name:   "connected with events",
			status: &rpc.MonitorStatus{Connected: &yes, EventsLogged: 42},
			access: member, want: backend.DiagOK, wantDetails: "42 events",
		},
		{
			name:   "connected, no events yet",
			status: &rpc.MonitorStatus{Connected: &yes},
			access: member, want: backend.DiagWarn,
		},
		{
			// The regression this grader exists for: events were logged before
			// the daemon disconnected, and it captures nothing now.
			name:   "disconnected after logging events",
			status: &rpc.MonitorStatus{Connected: &no, EventsLogged: 1000, LastConnectError: "connection reset"},
			access: member, want: backend.DiagFail, wantDetails: "connection reset", wantHint: "--service",
		},
		{
			// Permission denied from something other than group ownership
			// (mode bits, ACL, LSM) must not read as "healthy".
			name:   "disconnected, permission denied, group member",
			status: &rpc.MonitorStatus{Connected: &no, LastConnectError: "permission denied"},
			access: member, want: backend.DiagFail, wantDetails: "permission denied",
		},
		{
			name:   "disconnected, foreign group",
			status: &rpc.MonitorStatus{Connected: &no, LastConnectError: "permission denied"},
			access: foreign, want: backend.DiagFail, wantDetails: "libvirt-qemu", wantHint: "usermod -aG libvirt-qemu",
		},
		{
			name:   "disconnected, ownership unknown",
			status: &rpc.MonitorStatus{Connected: &no},
			access: nil, want: backend.DiagFail,
		},
		{
			name:   "old daemon, events logged",
			status: &rpc.MonitorStatus{EventsLogged: 5},
			access: member, want: backend.DiagOK, wantDetails: "unknown",
		},
		{
			name:   "old daemon, no events, foreign group",
			status: &rpc.MonitorStatus{},
			access: foreign, want: backend.DiagFail, wantHint: "usermod",
		},
		{
			name:   "old daemon, no events",
			status: &rpc.MonitorStatus{},
			access: member, want: backend.DiagWarn, wantHint: "abox stop dev",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := monitorStatusDiagnostic("dev", paths, tt.status, tt.access)
			if d.Name != diagNameMonitor {
				t.Errorf("name = %q, want %q", d.Name, diagNameMonitor)
			}
			if d.Severity != tt.want {
				t.Errorf("severity = %v, want %v (details %q)", d.Severity, tt.want, d.Details)
			}
			if !strings.Contains(d.Details, tt.wantDetails) {
				t.Errorf("details = %q, want substring %q", d.Details, tt.wantDetails)
			}
			if !strings.Contains(d.Hint, tt.wantHint) {
				t.Errorf("hint = %q, want substring %q", d.Hint, tt.wantHint)
			}
			if d.Severity == backend.DiagFail && d.Hint == "" {
				t.Error("failure must carry a hint")
			}
		})
	}
}
