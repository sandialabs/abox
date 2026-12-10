//go:build linux

package libvirt

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/virsh"
)

// testUID is the calling user in the orphan tests; otherUID is another user on
// the same shared libvirtd.
const (
	testUID  = 1000
	otherUID = 1001
)

func TestOrphanedDomains(t *testing.T) {
	cases := []struct {
		name    string
		domains []string
		known   []string
		want    []string
	}{
		{
			name:    "orphan among known",
			domains: []string{"abox-1000-dev", "abox-1000-gone"},
			known:   []string{"dev"},
			want:    []string{"gone"},
		},
		{
			name:    "all known",
			domains: []string{"abox-1000-a", "abox-1000-b-c"},
			known:   []string{"a", "b-c"},
			want:    nil,
		},
		{
			name:    "no instances configured",
			domains: []string{"abox-1000-stale"},
			known:   []string{},
			want:    []string{"stale"},
		},
		{
			// The shared-host hazard: another user's VMs are never ours to clean up.
			name:    "other users' domains ignored",
			domains: []string{"abox-1001-gone", "abox-10000-gone", "abox-100-gone"},
			known:   []string{},
			want:    nil,
		},
		{
			// Legacy names carry no owner, so they are never attributed to anyone.
			name:    "legacy and non-abox domains ignored",
			domains: []string{"abox-gone", "abox-1000-", "default", "win10"},
			known:   []string{},
			want:    nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := orphanedDomains(tc.domains, tc.known, testUID)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("orphanedDomains(%v, %v) = %v, want %v", tc.domains, tc.known, got, tc.want)
			}
		})
	}
}

func TestOrphanedNetworks(t *testing.T) {
	gone := config.GenerateBridgeName(testUID, "gone")
	live := config.GenerateBridgeName(testUID, "dev")
	foreign := config.GenerateBridgeName(otherUID, "gone")
	nets := []string{"default", live, gone, foreign, "abox-gone", "ab-0123456789ab"}

	got := orphanedNetworks(nets, []string{"gone", "missing"}, testUID)
	if want := []string{gone}; !slices.Equal(got, want) {
		t.Fatalf("orphanedNetworks = %v, want %v (only the orphan's own network)", got, want)
	}
	if got := orphanedNetworks(nets, nil, testUID); got != nil {
		t.Errorf("no orphan domains: orphanedNetworks = %v, want none", got)
	}
}

func TestOrphanDiagnostic(t *testing.T) {
	errList := errors.New("virsh: boom")
	devDom, devNet := config.DomainNameFor(testUID, "dev"), config.GenerateBridgeName(testUID, "dev")
	goneDom, goneNet := config.DomainNameFor(testUID, "gone"), config.GenerateBridgeName(testUID, "gone")

	t.Run("clean scan is OK", func(t *testing.T) {
		d := orphanDiagnostic([]string{devNet}, nil, []string{devDom}, nil, []string{"dev"}, testUID)
		if d.Severity != backend.DiagOK {
			t.Fatalf("severity = %v, want OK (%+v)", d.Severity, d)
		}
	})

	t.Run("both listings failed skips", func(t *testing.T) {
		d := orphanDiagnostic(nil, errList, nil, errList, []string{"dev"}, testUID)
		if d.Severity != backend.DiagSkip {
			t.Fatalf("severity = %v, want skip (%+v)", d.Severity, d)
		}
	})

	t.Run("unknown instance list never flags live resources", func(t *testing.T) {
		// nil known means "could not determine", not "no instances": comparing
		// against it would flag live instances with a destructive cleanup hint.
		d := orphanDiagnostic([]string{devNet}, nil, []string{devDom}, nil, nil, testUID)
		if d.Severity != backend.DiagSkip {
			t.Fatalf("severity = %v, want skip (%+v)", d.Severity, d)
		}
		if strings.Contains(d.Details, devDom) || d.Hint != "" {
			t.Errorf("must not name resources or hint cleanup; got %+v", d)
		}
	})

	t.Run("empty non-nil known flags this user's domains", func(t *testing.T) {
		d := orphanDiagnostic(nil, nil, []string{"abox-1000-stale"}, nil, []string{}, testUID)
		if d.Severity != backend.DiagWarn || !strings.Contains(d.Details, "abox-1000-stale") {
			t.Fatalf("no instances configured: stale resources are orphans; got %+v", d)
		}
	})

	t.Run("orphans warn with exact cleanup commands", func(t *testing.T) {
		d := orphanDiagnostic([]string{devNet, goneNet}, nil, []string{devDom, goneDom}, nil, []string{"dev"}, testUID)
		if d.Severity != backend.DiagWarn {
			t.Fatalf("severity = %v, want warn (%+v)", d.Severity, d)
		}
		if !strings.Contains(d.Details, goneDom) || !strings.Contains(d.Details, goneNet) {
			t.Errorf("Details = %q, want the orphan domain and its network named", d.Details)
		}
		for _, want := range []string{"destroy " + goneDom, "undefine " + goneDom, "net-undefine " + goneNet} {
			if !strings.Contains(d.Hint, want) {
				t.Errorf("Hint = %q, want it to contain %q", d.Hint, want)
			}
		}
		// A still-running orphan must be stopped first: undefine alone leaves
		// it running as an untracked transient domain.
		if strings.Index(d.Hint, "destroy "+goneDom) > strings.Index(d.Hint, "undefine "+goneDom) {
			t.Errorf("Hint = %q, want destroy before undefine", d.Hint)
		}
		if strings.Contains(d.Details+d.Hint, devDom) || strings.Contains(d.Details+d.Hint, devNet) {
			t.Errorf("live instance named as an orphan; got %+v", d)
		}
	})

	t.Run("other users' resources are never named", func(t *testing.T) {
		// Regression for the shared-host hazard: libvirt group members can
		// undefine any domain, so the hint must never point at someone else's.
		foreignDom := config.DomainNameFor(otherUID, "gone")
		foreignNet := config.GenerateBridgeName(otherUID, "gone")
		d := orphanDiagnostic([]string{foreignNet, "abox-legacy"}, nil, []string{foreignDom, "abox-legacy"}, nil, []string{}, testUID)
		if d.Severity != backend.DiagOK {
			t.Fatalf("severity = %v, want OK (%+v)", d.Severity, d)
		}
		if d.Details != "" || d.Hint != "" {
			t.Errorf("foreign or legacy resources named; got %+v", d)
		}
	})

	t.Run("one failed listing never claims OK", func(t *testing.T) {
		d := orphanDiagnostic([]string{devNet}, nil, nil, errList, []string{"dev"}, testUID)
		if d.Severity != backend.DiagWarn {
			t.Fatalf("severity = %v, want warn (%+v)", d.Severity, d)
		}
		if !strings.Contains(d.Details, "domains could not be listed") {
			t.Errorf("Details = %q, want the unlistable category reported", d.Details)
		}
		if d.Hint != "" {
			t.Errorf("no orphans found: Hint = %q, want empty (cleanup hint would mislead)", d.Hint)
		}
	})

	t.Run("failed network listing still reports orphan domains", func(t *testing.T) {
		d := orphanDiagnostic(nil, errList, []string{goneDom}, nil, []string{}, testUID)
		if d.Severity != backend.DiagWarn {
			t.Fatalf("severity = %v, want warn (%+v)", d.Severity, d)
		}
		if !strings.Contains(d.Details, goneDom) || !strings.Contains(d.Details, "networks could not be listed") {
			t.Errorf("Details = %q, want the orphan domain and the unlistable networks", d.Details)
		}
		if !strings.Contains(d.Hint, "undefine "+goneDom) {
			t.Errorf("Hint = %q, want the domain cleanup command", d.Hint)
		}
	})
}

// hangingVirsh installs a virsh commander that blocks every call until the
// test ends, simulating a libvirtd that accepts the socket but never answers.
// It returns a live count of virsh invocations.
func hangingVirsh(t *testing.T) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	release := make(chan struct{})
	prev := virsh.SetCommander(&virsh.MockCommander{RunFunc: func(string, ...string) (string, error) {
		calls.Add(1)
		<-release
		return "", errors.New("released")
	}})
	t.Cleanup(func() {
		close(release)
		virsh.SetCommander(prev)
	})
	return &calls
}

// TestBounded_ContextDeadline: a probe that never returns is cut off by the
// caller's deadline and reported as a failure.
func TestBounded_ContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	block := make(chan struct{})
	defer close(block)

	start := time.Now()
	d := bounded(ctx, "probe", func() backend.Diagnostic { <-block; return backend.Diagnostic{Severity: backend.DiagOK} })
	if d.Severity != backend.DiagFail {
		t.Fatalf("severity = %v, want fail for a hung probe (%+v)", d.Severity, d)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("bounded returned after %v, want promptly after the 20ms deadline", elapsed)
	}
}

// TestDiagnoseHost_HungLibvirtdSkipsOrphanScan: once libvirtd is known not to
// answer, the orphan scan must not issue more virsh calls that would each wait
// out their own timeout.
func TestDiagnoseHost_HungLibvirtdSkipsOrphanScan(t *testing.T) {
	calls := hangingVirsh(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	diags := (&Backend{}).DiagnoseHost(ctx, []string{})

	sev := map[string]backend.DiagSeverity{}
	for _, d := range diags {
		sev[d.Name] = d.Severity
	}
	if sev[diagNameLibvirtd] != backend.DiagFail {
		t.Errorf("libvirtd severity = %v, want fail", sev[diagNameLibvirtd])
	}
	if sev[diagNameOrphans] != backend.DiagSkip {
		t.Errorf("orphan scan severity = %v, want skip when libvirtd is unreachable", sev[diagNameOrphans])
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("virsh invoked %d times, want 1 (only the reachability probe)", n)
	}
}
