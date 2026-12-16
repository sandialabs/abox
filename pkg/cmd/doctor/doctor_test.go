package doctor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sandialabs/abox/internal/allowlist"
	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
	"github.com/sandialabs/abox/internal/instance"
	"github.com/sandialabs/abox/internal/iostreams"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

// fakeBackend is a minimal backend.Backend for registry tests.
type fakeBackend struct{ name string }

func (f *fakeBackend) Name() string                               { return f.name }
func (f *fakeBackend) IsAvailable() error                         { return nil }
func (f *fakeBackend) VM() backend.VMManager                      { return nil }
func (f *fakeBackend) Network() backend.NetworkManager            { return nil }
func (f *fakeBackend) Disk() backend.DiskManager                  { return nil }
func (f *fakeBackend) Snapshot() backend.SnapshotManager          { return nil }
func (f *fakeBackend) EgressController() backend.EgressController { return nil }
func (f *fakeBackend) MonitorTransport() backend.MonitorTransport { return nil }
func (f *fakeBackend) DryRun(_ *config.Instance, _ *config.Paths, _ io.Writer, _ backend.VMCreateOptions) error {
	return nil
}
func (f *fakeBackend) ResourceNames(name string) backend.ResourceNames {
	return backend.ResourceNames{Instance: name}
}
func (f *fakeBackend) GenerateMAC() string { return "00:00:00:00:00:00" }
func (f *fakeBackend) StorageDir() string  { return "/tmp/fake" }

func TestNewCmdDoctor_CapturesOptions(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios}

	var captured *Options
	cmd := NewCmdDoctor(f, func(opts *Options) error {
		captured = opts
		return nil
	})
	cmd.SetArgs([]string{"dev", "--plain"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute() error: %v", err)
	}
	if captured == nil {
		t.Fatal("runF not called")
	}
	if captured.Name != "dev" || !captured.Plain {
		t.Errorf("captured = %+v, want Name=dev Plain=true", captured)
	}
}

func TestNewCmdDoctor_RequiresExactlyOneArg(t *testing.T) {
	ios, _, _, _ := iostreams.Test()
	f := &factory.Factory{IO: ios}
	for _, args := range [][]string{{}, {"a", "b"}} {
		cmd := NewCmdDoctor(f, func(*Options) error { return nil })
		cmd.SetArgs(args)
		cmd.SetOut(ios.Out)
		cmd.SetErr(ios.ErrOut)
		if err := cmd.Execute(); err == nil {
			t.Errorf("Execute(%v) = nil, want arg-count error", args)
		}
	}
}

func TestKindPrecedence(t *testing.T) {
	cases := []struct {
		name string
		r    CheckResult
		want resultKind
	}{
		{"pass", CheckResult{Passed: true}, kindPass},
		{"fail", CheckResult{}, kindFail},
		{"warn", CheckResult{Warn: true}, kindWarn},
		{"skip beats pass", CheckResult{Skipped: true, Passed: true}, kindSkip},
		{"skip beats warn", CheckResult{Skipped: true, Warn: true}, kindSkip},
		{"pass beats warn", CheckResult{Passed: true, Warn: true}, kindPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := kind(tc.r); got != tc.want {
				t.Fatalf("kind(%+v) = %v, want %v", tc.r, got, tc.want)
			}
		})
	}
}

func TestCountResults(t *testing.T) {
	results := []CheckResult{
		{Passed: true},
		{Passed: true},
		{},
		{Warn: true},
		{Skipped: true},
	}
	passed, failed, warned, skipped := CountResults(results)
	if passed != 2 || failed != 1 || warned != 1 || skipped != 1 {
		t.Fatalf("CountResults = %d/%d/%d/%d, want 2/1/1/1", passed, failed, warned, skipped)
	}
}

func TestResultsFromDiagnostics(t *testing.T) {
	diags := []backend.Diagnostic{
		{Name: "ok", Severity: backend.DiagOK, Details: "fine"},
		{Name: "warn", Severity: backend.DiagWarn, Hint: "advice"},
		{Name: "fail", Severity: backend.DiagFail},
		{Name: "skip", Severity: backend.DiagSkip},
	}
	results := resultsFromDiagnostics(diags)
	if len(results) != 4 {
		t.Fatalf("got %d results, want 4", len(results))
	}
	wantKinds := []resultKind{kindPass, kindWarn, kindFail, kindSkip}
	for i, want := range wantKinds {
		if got := kind(results[i]); got != want {
			t.Errorf("result %q kind = %v, want %v", results[i].Name, got, want)
		}
	}
	if results[0].Details != "fine" || results[1].Hint != "advice" {
		t.Error("Details/Hint not carried through")
	}
}

// TestRegistryInvariants guards the properties both runners rely on: valid
// phases and a stable per-phase structure. (Names cannot be asserted statically
// because most checks compute them at run time.)
func TestRegistryInvariants(t *testing.T) {
	checks := allChecks
	if len(checks) == 0 {
		t.Fatal("registry is empty")
	}
	for i, c := range checks {
		if c.phase < phaseHost || c.phase > lastPhase {
			t.Errorf("check %d has invalid phase %d", i, c.phase)
		}
		if c.run == nil {
			t.Errorf("check %d has nil run", i)
		}
		if c.parallel && c.phase != phaseFilters {
			t.Errorf("check %d is parallel outside the filters phase; verify runState writes stay race-free", i)
		}
	}
	// Every phase must have at least one check so phase headers never render
	// over an empty section.
	for phase := phaseHost; phase <= lastPhase; phase++ {
		found := false
		for _, c := range checks {
			if c.phase == phase {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("phase %d (%s) has no checks", phase, phaseTitles[phase])
		}
	}
}

// TestRunPhase_AbortSkipsLaterChecks exercises the config-failure path: a
// missing instance aborts phase 1 after the config check and suppresses all
// later phases.
// TestRunDoctor_FailureExitsNonZero drives the real plain runner through the
// real registry: a missing instance fails the config check, which must turn
// into a non-zero exit (ErrSilent) after the summary is printed.
func TestRunDoctor_FailureExitsNonZero(t *testing.T) {
	f := factory.New()
	ios, _, _, _ := iostreams.Test()
	f.IO = ios

	err := runDoctor(f, "definitely-missing-instance-for-doctor-test")
	if _, ok := errors.AsType[*cmdutil.ErrSilent](err); !ok {
		t.Fatalf("runDoctor error = %v, want *cmdutil.ErrSilent", err)
	}
}

// TestRunPhase_ParallelResultsInRegistryOrder: parallel checks complete in
// any order, but results must come back in registry order so output is stable.
func TestRunPhase_ParallelResultsInRegistryOrder(t *testing.T) {
	orig := allChecks
	t.Cleanup(func() { allChecks = orig })
	delayed := func(name string, d time.Duration) func(*runState) []CheckResult {
		return func(*runState) []CheckResult {
			time.Sleep(d)
			return []CheckResult{{Name: name, Passed: true}}
		}
	}
	allChecks = []check{
		{phase: phaseFilters, parallel: true, run: delayed("slow", 50*time.Millisecond)},
		{phase: phaseFilters, parallel: true, run: delayed("fast", 0)},
		{phase: phaseFilters, run: delayed("sequential", 0)},
	}

	results := runPhase(&runState{}, phaseFilters)
	var names []string
	for _, r := range results {
		names = append(names, r.Name)
	}
	if want := []string{"slow", "fast", "sequential"}; !slices.Equal(names, want) {
		t.Fatalf("results = %v, want %v", names, want)
	}
}

func TestRunPhase_AbortSkipsLaterChecks(t *testing.T) {
	st := newRunState(factory.New(), "definitely-missing-instance-for-doctor-test")
	results := runPhase(st, phaseHost)
	if !st.aborted {
		t.Fatal("expected aborted state for a missing instance")
	}
	if len(results) != 1 {
		t.Fatalf("got %d phase-1 results, want 1 (just the config check)", len(results))
	}
	if kind(results[0]) != kindFail {
		t.Errorf("config check = %v, want fail", kind(results[0]))
	}
	if st.loadErr == nil {
		t.Error("loadErr not set")
	} else if !strings.Contains(st.loadErr.Error(), "does not exist") {
		// loadErr must carry the real load error (the TUI prints it verbatim),
		// not a canned message that misdescribes e.g. a corrupt config.
		t.Errorf("loadErr = %q, want the underlying LoadRequired error", st.loadErr)
	}
	if later := runPhase(st, phaseFilters); later != nil {
		t.Errorf("aborted run still produced phase-2 results: %v", later)
	}
}

var errBoom = errors.New("boom")

func TestAllowlistResult(t *testing.T) {
	domains := map[string]bool{"github.com": true}

	if r := allowlistResult("dev", allowlist.ModeActive, domains, nil); kind(r) != kindPass {
		t.Errorf("active with domains: %+v, want pass", r)
	}
	if r := allowlistResult("dev", allowlist.ModePassive, nil, nil); kind(r) != kindSkip {
		t.Errorf("passive mode: %+v, want skip (empty allowlist is harmless)", r)
	}
	if r := allowlistResult("dev", allowlist.ModeActive, nil, errBoom); kind(r) != kindWarn {
		t.Errorf("unreadable allowlist: %+v, want warn", r)
	}

	r := allowlistResult("dev", allowlist.ModeActive, map[string]bool{}, nil)
	if kind(r) != kindWarn {
		t.Fatalf("active with empty allowlist: %+v, want warn", r)
	}
}

// TestDiagramEgressSlot_WorseOf verifies the shared egress slot keeps the
// worse of the two egress results in either arrival order: a passing "defined"
// must never paint over a failed "enforced".
func TestDiagramEgressSlot_WorseOf(t *testing.T) {
	pass := CheckResult{Name: CheckNameEgressDefined, Passed: true}
	fail := CheckResult{Name: CheckNameEgressEnforced}

	m := tuiModel{diagramState: NewDiagramState()}
	m.updateDiagramStateByName(pass.Name, pass)
	m.updateDiagramStateByName(fail.Name, fail)
	if m.diagramState.Egress != StatusFail {
		t.Errorf("pass then fail: Egress = %q, want FAIL", m.diagramState.Egress)
	}

	m = tuiModel{diagramState: NewDiagramState()}
	m.updateDiagramStateByName(fail.Name, fail)
	m.updateDiagramStateByName(pass.Name, pass)
	if m.diagramState.Egress != StatusFail {
		t.Errorf("fail then pass: Egress = %q, want FAIL", m.diagramState.Egress)
	}

	m = tuiModel{diagramState: NewDiagramState()}
	m.updateDiagramStateByName(pass.Name, pass)
	m.updateDiagramStateByName(CheckNameEgressEnforced, CheckResult{Name: CheckNameEgressEnforced, Warn: true})
	if m.diagramState.Egress != StatusWarn {
		t.Errorf("pass then warn: Egress = %q, want WARN", m.diagramState.Egress)
	}
}

// TestFilterStateForVM pins the stopped-VM adjustment: `abox stop` kills the
// filter daemons, so a down daemon must not fail doctor for a stopped
// instance (that would break the stopped-is-advisory exit contract), while a
// daemon that outlived its VM is advisory.
func TestFilterStateForVM(t *testing.T) {
	failRes := CheckResult{Name: CheckNameDNSFilter, Details: "socket not found"}
	passRes := CheckResult{Name: CheckNameDNSFilter, Passed: true, Details: "mode: active, port: 5300"}

	if r := filterStateForVM(failRes, true, "dev"); kind(r) != kindFail {
		t.Errorf("running VM, daemon down: %+v, want fail", r)
	}
	if r := filterStateForVM(passRes, true, "dev"); kind(r) != kindPass {
		t.Errorf("running VM, daemon up: %+v, want pass", r)
	}

	r := filterStateForVM(failRes, false, "dev")
	if kind(r) != kindSkip || r.Details != detailVMNotRunning {
		t.Errorf("stopped VM, daemon down: %+v, want skip (expected state)", r)
	}

	r = filterStateForVM(passRes, false, "dev")
	if kind(r) != kindWarn {
		t.Fatalf("stopped VM, daemon up: %+v, want warn (daemon outlived its VM)", r)
	}
}

// TestResourceNamesResult pins the naming-scheme grading: an instance this
// version does not manage is a hard failure carrying the salvage hint.
func TestResourceNamesResult(t *testing.T) {
	if r := resourceNamesResult(nil); kind(r) != kindPass {
		t.Errorf("current names: kind = %v, want pass (%+v)", kind(r), r)
	}
	legacy := &config.Instance{Name: "dev", Backend: "libvirt", Bridge: config.LegacyBridgeName("dev")}
	r := resourceNamesResult(instance.RequireCurrent(legacy))
	if kind(r) != kindFail {
		t.Errorf("legacy names: kind = %v, want fail (%+v)", kind(r), r)
	}
	if !strings.Contains(r.Hint, "abox export dev") {
		t.Errorf("legacy names: hint %q lacks the export salvage path", r.Hint)
	}
}

// TestVMRunningResult pins the state grading: a deliberately stopped (or
// paused) instance is advisory and must not fail doctor's exit code, while a
// crash or an undeterminable state is a real failure.
func TestVMRunningResult(t *testing.T) {
	cases := []struct {
		state backend.VMState
		want  resultKind
	}{
		{backend.VMStateRunning, kindPass},
		{backend.VMStateStopped, kindWarn},
		{backend.VMStateShutdown, kindWarn},
		{backend.VMStatePaused, kindWarn},
		{backend.VMStateCrashed, kindFail},
		{backend.VMStateUnknown, kindFail},
	}
	for _, tc := range cases {
		r := vmRunningResult(tc.state, "dev")
		if kind(r) != tc.want {
			t.Errorf("state %s: kind = %v, want %v (%+v)", tc.state, kind(r), tc.want, r)
		}
	}
}

func TestEgressDefinedResult(t *testing.T) {
	if r := egressDefinedResult("dev", true, nil); kind(r) != kindPass {
		t.Errorf("defined: %+v, want pass", r)
	}
	if r := egressDefinedResult("dev", false, errBoom); kind(r) != kindWarn {
		t.Errorf("verify error: %+v, want warn", r)
	}
	r := egressDefinedResult("dev", false, nil)
	if kind(r) != kindFail {
		t.Fatalf("not defined: %+v, want fail", r)
	}
}

// TestErrHintBridge verifies that converting a hint-carrying error into a
// CheckResult recovers the origin's remediation: ErrHint.Error() omits the
// hint, so without the bridge it would be silently dropped.
func TestErrHintBridge(t *testing.T) {
	hinted := &errhint.ErrHint{Err: errBoom, Hint: "reinstall the helper"}

	if got := errHintOf(hinted); got != "reinstall the helper" {
		t.Errorf("errHintOf(hinted) = %q", got)
	}
	if got := errHintOf(fmt.Errorf("wrapped: %w", hinted)); got != "reinstall the helper" {
		t.Errorf("errHintOf(wrapped) = %q, want the hint through the chain", got)
	}
	if got := errHintOf(errBoom); got != "" {
		t.Errorf("errHintOf(plain) = %q, want empty", got)
	}

	r := egressEnforcedResult("dev", false, hinted, true)
	if kind(r) != kindWarn || r.Hint != "reinstall the helper" {
		t.Errorf("egressEnforcedResult must surface the origin hint; got %+v", r)
	}
}

func TestEgressEnforcedResult(t *testing.T) {
	cases := []struct {
		name          string
		enforced      bool
		err           error
		authoritative bool
		want          resultKind
		wantDetail    string
	}{
		{"active and kernel-verified", true, nil, true, kindPass, ""},
		// A marker survives pfctl -d / -F all, so it can only warn.
		{"marker only (macOS pf) is never a pass", true, nil, false, kindWarn, "live pf state not verified"},
		{"not enforced", false, nil, true, kindFail, ""},
		{"cannot verify", false, errBoom, true, kindWarn, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := egressEnforcedResult("dev", tc.enforced, tc.err, tc.authoritative)
			if kind(r) != tc.want {
				t.Errorf("kind = %v, want %v (%+v)", kind(r), tc.want, r)
			}
			if !strings.Contains(r.Details, tc.wantDetail) {
				t.Errorf("Details = %q, want it to contain %q", r.Details, tc.wantDetail)
			}
		})
	}
}

// TestCheckConfig_BackendFallbackWarns verifies that an instance recorded
// against an unavailable backend is still diagnosed (via AutoDetect) but with
// a warn result naming the substitution — never silently.
func TestCheckConfig_BackendFallbackWarns(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	backend.ResetForTesting()
	defer backend.ResetForTesting()
	backend.Register("fake", 10, func() backend.Backend { return &fakeBackend{name: "fake"} })

	paths, err := config.GetPaths("dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.Config), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "version: 1\nname: dev\nbackend: gone\ncpus: 2\nmemory: 2048\ndisk: 20G\n"
	if err := os.WriteFile(paths.Config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	st := newRunState(factory.New(), "dev")
	results := checkConfig(st)

	if st.aborted {
		t.Fatalf("fallback must not abort the run; results: %+v", results)
	}
	if st.be == nil || st.be.Name() != "fake" {
		t.Fatalf("expected auto-detected fake backend, got %v", st.be)
	}
	var warn *CheckResult
	for i := range results {
		if results[i].Name == CheckNameBackend {
			warn = &results[i]
		}
	}
	if warn == nil {
		t.Fatalf("no %s result; results: %+v", CheckNameBackend, results)
	}
	if kind(*warn) != kindWarn {
		t.Errorf("backend fallback = %v, want warn (%+v)", kind(*warn), *warn)
	}
	for _, want := range []string{`"gone"`, `"fake"`} {
		if !strings.Contains(warn.Details, want) {
			t.Errorf("Details = %q, want it to contain %s", warn.Details, want)
		}
	}
}

func TestParseHelperVersion(t *testing.T) {
	cases := []struct {
		out         string
		ver, commit string
		wantOK      bool
	}{
		{"abox-helper v1.2.3 (commit: abc1234, built: 2026-01-01)\n", "v1.2.3", "abc1234", true},
		{"abox-helper dev (commit: none, built: unknown)", "dev", "none", true},
		{"abox-helper v1.2.3", "", "", false},
		{"something else entirely", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		ver, commit, ok := parseHelperVersion(tc.out)
		if ver != tc.ver || commit != tc.commit || ok != tc.wantOK {
			t.Errorf("parseHelperVersion(%q) = %q,%q,%v want %q,%q,%v", tc.out, ver, commit, ok, tc.ver, tc.commit, tc.wantOK)
		}
	}
}

func TestRequiredToolsResult(t *testing.T) {
	if r := requiredToolsResult(nil, nil); !r.Passed {
		t.Errorf("no missing tools: %+v, want pass", r)
	}

	r := requiredToolsResult([]string{"iptables", "virsh"}, []string{"no ISO creation tool (need genisoimage or xorriso)"})
	if kind(r) != kindFail {
		t.Fatalf("missing tools: kind = %v, want fail", kind(r))
	}
	for _, want := range []string{"missing: iptables, virsh", "no ISO creation tool"} {
		if !strings.Contains(r.Details, want) {
			t.Errorf("Details = %q, want it to contain %q", r.Details, want)
		}
	}

	if r := requiredToolsResult(nil, []string{"no privilege escalation tool (need pkexec or sudo)"}); kind(r) != kindFail {
		t.Errorf("unsatisfied group alone must fail: %+v", r)
	}
}

func TestDuplicateSubnets(t *testing.T) {
	dups := duplicateSubnets(map[string]string{
		"a": "192.168.130.0/24",
		"b": "192.168.130.0/24",
		"c": "192.168.131.0/24",
	})
	if len(dups) != 1 {
		t.Fatalf("got %d duplicate subnets, want 1: %v", len(dups), dups)
	}
	holders := dups["192.168.130.0/24"]
	if len(holders) != 2 {
		t.Fatalf("holders = %v, want a and b", holders)
	}
	if got := duplicateSubnets(map[string]string{"a": "10.0.0.0/24"}); len(got) != 0 {
		t.Fatalf("unique subnets reported as duplicates: %v", got)
	}
}

func TestCheckFilterConsistency(t *testing.T) {
	alive := CheckResult{Passed: true}
	dead := CheckResult{}

	// PID file in a temp dir never references a live process.
	stalePID := t.TempDir() + "/dns.pid"

	t.Run("rpc alive, pid dead -> warn", func(t *testing.T) {
		r := checkFilterConsistency(CheckNameDNSConsistency, "dnsfilter", "dev", stalePID, "svc.log", alive, 0, 0)
		if kind(r) != kindWarn {
			t.Fatalf("kind = %v, want warn (%+v)", kind(r), r)
		}
	})
	t.Run("both dead -> skip (already reported)", func(t *testing.T) {
		r := checkFilterConsistency(CheckNameDNSConsistency, "dnsfilter", "dev", stalePID, "svc.log", dead, 0, 0)
		if kind(r) != kindSkip {
			t.Fatalf("kind = %v, want skip (%+v)", kind(r), r)
		}
	})
}

// TestHostProbes_SkipWhenVMStopped verifies neither probe runs for a stopped
// VM: a passing probe would report "the problem is guest-side" when there is
// no guest at all.
func TestHostProbes_SkipWhenVMStopped(t *testing.T) {
	st := &runState{dnsResult: CheckResult{Passed: true}, httpResult: CheckResult{Passed: true}}
	for _, check := range []func(*runState) CheckResult{checkHostDNSProbe, checkHostHTTPProbe} {
		r := check(st)
		if kind(r) != kindSkip || r.Details != "VM not running" {
			t.Errorf("stopped VM: got %+v, want skip with 'VM not running'", r)
		}
	}
}

func TestHostProbeAddr(t *testing.T) {
	if got := hostProbeAddr("0.0.0.0"); got != "127.0.0.1" {
		t.Errorf("hostProbeAddr(0.0.0.0) = %q, want 127.0.0.1", got)
	}
	if got := hostProbeAddr("192.168.130.1"); got != "192.168.130.1" {
		t.Errorf("hostProbeAddr(gateway) = %q, want gateway", got)
	}
}

// TestResultRendering_SanitizesGuestText pins that guest-controlled text in a
// result (e.g. the guest's HTTP_PROXY value) cannot inject terminal escapes or
// line breaks into either the plain or the TUI output.
func TestResultRendering_SanitizesGuestText(t *testing.T) {
	r := CheckResult{
		Name:    "Proxy environment",
		Details: "HTTP_PROXY=x\r\x1b[32m✓ forged\u009b2J\nnext",
		Hint:    "Expected \x1b]52;c;ZXZpbA==\x07",
	}
	check := func(t *testing.T, out string) {
		t.Helper()
		for _, bad := range []string{"\x1b", "\r", "\x07", "\u009b"} {
			if strings.Contains(out, bad) {
				t.Errorf("output contains %q: %q", bad, out)
			}
		}
		if strings.Contains(out, "forged\n") || strings.Contains(out, "\nnext") {
			t.Errorf("guest newline leaked into output: %q", out)
		}
	}
	t.Run("plain", func(t *testing.T) {
		var sb strings.Builder
		printResult(&sb, r)
		check(t, sb.String())
	})
	t.Run("tui", func(t *testing.T) {
		m := tuiModel{results: []CheckResult{r}}
		var sb strings.Builder
		m.writeResultList(&sb, kindFail)
		if sb.Len() == 0 {
			t.Fatal("writeResultList rendered nothing for a failed result")
		}
		check(t, sb.String())
	})
}

func TestHealthcheckResolved(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{"getent ahosts answer", "127.0.0.1       STREAM healthcheck.abox.local\n127.0.0.1       DGRAM  \n127.0.0.1       RAW    \n", true},
		{"empty (NXDOMAIN or timeout)", "", false},
		{"wrong address", "10.10.12.1      STREAM healthcheck.abox.local\n", false},
		{"loopback only as substring", "127.0.0.10      STREAM healthcheck.abox.local\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := healthcheckResolved(tt.output); got != tt.want {
				t.Errorf("healthcheckResolved(%q) = %v, want %v", tt.output, got, tt.want)
			}
		})
	}
}
