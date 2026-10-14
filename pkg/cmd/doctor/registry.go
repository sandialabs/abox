package doctor

import (
	"context"
	"fmt"
	"sync"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/instance"
	"github.com/sandialabs/abox/pkg/cmd/factory"
)

// Check phases. Both runners (plain and TUI) execute the same registry
// phase-by-phase, so a check wired here appears in both — the registry exists
// precisely because the two runners used to wire checks separately and drifted.
const (
	phaseHost         = 1
	phaseFilters      = 2
	phaseConnectivity = 3
	phaseInVM         = 4
	phaseSecurity     = 5

	// lastPhase is the final phase; both runners iterate phaseHost through
	// lastPhase, so adding a phase means bumping this (and nothing else).
	lastPhase = phaseSecurity
)

// phaseTitles maps a phase to its section heading.
var phaseTitles = map[int]string{
	phaseHost:         "Host Checks",
	phaseFilters:      "Filter Services",
	phaseConnectivity: "VM Connectivity",
	phaseInVM:         "In-VM Network",
	phaseSecurity:     "Security",
}

// runState carries the data checks compute for and read from each other
// (instance config, VM liveness, SSH reachability, filter RPC outcomes). A
// single runState lives for one doctor run; phases execute in order, and
// within a phase the parallel group completes before sequential entries run,
// so reads always observe writes from earlier checks.
type runState struct {
	name  string
	f     *factory.Factory
	inst  *config.Instance
	paths *config.Paths
	be    backend.Backend

	vmIP      string
	vmRunning bool
	sshWorks  bool

	dnsResult, httpResult CheckResult
	// dnsLivePort/httpLivePort are the ports the filter daemons report
	// actually listening on (0 when the status RPC failed), checked against
	// the configured ports and used by the host-side probes.
	dnsLivePort  int
	httpLivePort int
	// dnsMode is the live filter mode the dnsfilter daemon reports ("" when
	// the status RPC failed); the allowlist check gates on it.
	dnsMode string

	// instNames/instNamesErr cache config.List, read once in checkConfig and
	// shared by the checks needing the instance inventory (subnet uniqueness,
	// backend orphan scan).
	instNames    []string
	instNamesErr error

	// aborted is set when the instance config cannot be loaded; later phases
	// must not run. loadErr carries the failure for the TUI's error display.
	aborted bool
	loadErr error
}

func newRunState(f *factory.Factory, name string) *runState {
	return &runState{name: name, f: f}
}

// check is one registry entry. run may return multiple results (backend
// diagnostics report a dynamic set) and may record state on runState for later
// checks. parallel entries within a phase run concurrently with each other,
// before that phase's sequential entries.
type check struct {
	phase    int
	parallel bool
	run      func(*runState) []CheckResult
}

// one adapts a single-result check function to the registry signature.
func one(fn func(*runState) CheckResult) func(*runState) []CheckResult {
	return func(st *runState) []CheckResult { return []CheckResult{fn(st)} }
}

// allChecks is the single source of truth for what doctor runs and in which
// order. Add new checks here only — never wire a check directly into a runner.
var allChecks = []check{
	// Phase 1: host.
	{phase: phaseHost, run: checkConfig},
	{phase: phaseHost, run: checkResourceNames},
	{phase: phaseHost, run: one(checkRequiredTools)},
	{phase: phaseHost, run: one(checkVMRunning)},
	{phase: phaseHost, run: one(checkBridgeActive)},
	{phase: phaseHost, run: one(checkVMIP)},
	{phase: phaseHost, run: one(func(st *runState) CheckResult { return checkHostDiskSpace(st.paths) })},
	{phase: phaseHost, run: one(checkDiskLocation)},
	{phase: phaseHost, run: checkPrivilegeHelper},
	{phase: phaseHost, run: one(checkSubnetUniqueness)},
	{phase: phaseHost, run: backendHostDiagnostics},
	{phase: phaseHost, run: backendInstanceDiagnostics},

	// Phase 2: filter services. The two socket/RPC checks run concurrently;
	// the consistency checks run after them because they cross-check their
	// outcomes against the daemons' PID files and reported ports.
	{phase: phaseFilters, parallel: true, run: one(checkDNSFilterState)},
	{phase: phaseFilters, parallel: true, run: one(checkHTTPFilterState)},
	{phase: phaseFilters, run: one(checkDNSConsistency)},
	{phase: phaseFilters, run: one(checkHTTPConsistency)},
	{phase: phaseFilters, run: one(func(st *runState) CheckResult { return checkDNSUpstream(st.inst) })},
	{phase: phaseFilters, run: one(func(*runState) CheckResult { return checkHTTPUpstream() })},
	{phase: phaseFilters, run: one(checkAllowlistNotEmpty)},

	// Phase 3: connectivity. The host-side filter probes run only when SSH
	// is down, to split "guest broken" from "filter broken".
	{phase: phaseConnectivity, run: one(checkSSHConnection)},
	{phase: phaseConnectivity, run: one(checkHostDNSProbe)},
	{phase: phaseConnectivity, run: one(checkHostHTTPProbe)},

	// Phase 4: in-VM (all SSH-gated).
	{phase: phaseInVM, run: one(checkGatewayPing)},
	{phase: phaseInVM, run: one(func(st *runState) CheckResult {
		return checkInVMDNS(st.paths, st.inst, st.vmIP, st.sshWorks, st.dnsResult)
	})},
	{phase: phaseInVM, run: one(func(st *runState) CheckResult {
		return checkInVMHTTP(st.paths, st.inst, st.vmIP, st.sshWorks, st.httpResult)
	})},
	{phase: phaseInVM, run: one(sshGated(CheckNameGuestDisk, func(st *runState) CheckResult {
		return checkGuestDiskSpace(st.paths, st.inst.GetUser(), st.vmIP)
	}))},
	{phase: phaseInVM, run: one(sshGated(CheckNameProxyEnv, func(st *runState) CheckResult {
		return checkProxyEnvVars(st.paths, st.inst.GetUser(), st.vmIP, st.inst.Gateway, st.inst.HTTP.Port)
	}))},
	{phase: phaseInVM, run: one(sshGated(CheckNameDNSConfig, func(st *runState) CheckResult {
		return checkDNSConfig(st.paths, st.inst.GetUser(), st.vmIP, st.inst.Gateway)
	}))},

	// Phase 5: security. Graded egress enforcement; the enforced check may
	// consult the privilege helper (never interactively).
	{phase: phaseSecurity, run: one(checkEgressDefined)},
	{phase: phaseSecurity, run: one(checkEgressEnforced)},
}

// runPhase executes one phase of the registry against st: the parallel group
// concurrently (results in registry order), then the sequential entries in
// order. Returns nothing once the run is aborted.
func runPhase(st *runState, phase int) []CheckResult {
	if st.aborted {
		return nil
	}

	var par, seq []check
	for _, c := range allChecks {
		if c.phase != phase {
			continue
		}
		if c.parallel {
			par = append(par, c)
		} else {
			seq = append(seq, c)
		}
	}

	var results []CheckResult
	if len(par) > 0 {
		group := make([][]CheckResult, len(par))
		var wg sync.WaitGroup
		for i, c := range par {
			wg.Go(func() {
				group[i] = c.run(st)
			})
		}
		wg.Wait()
		for _, rs := range group {
			results = append(results, rs...)
		}
	}
	for _, c := range seq {
		if st.aborted {
			break
		}
		results = append(results, c.run(st)...)
	}
	return results
}

// sshGated wraps a check that needs a working SSH connection, reporting it
// skipped otherwise.
func sshGated(name string, fn func(*runState) CheckResult) func(*runState) CheckResult {
	return func(st *runState) CheckResult {
		if !st.sshWorks {
			return CheckResult{Name: name, Skipped: true}
		}
		return fn(st)
	}
}

// checkConfig loads the instance config and resolves its backend; everything
// else depends on it, so a failure aborts the run.
func checkConfig(st *runState) []CheckResult {
	var err error
	st.inst, st.paths, err = instance.LoadRequired(st.name)
	result := CheckResult{Name: CheckNameConfig, Passed: err == nil}
	if err != nil {
		result.Details = err.Error()
		result.Hint = "Check that the instance exists with 'abox list'"
		st.aborted = true
		// The real error, not a canned "not found": the TUI prints loadErr as
		// its exit message, and a corrupt config is not a missing instance.
		st.loadErr = err
		return []CheckResult{result}
	}
	results := []CheckResult{result}

	// Read the instance inventory once for the checks that compare against it.
	st.instNames, st.instNamesErr = config.List()

	// The factory-provided backend carries the injected egress/pf/storage
	// providers the security checks need; plain backend.ForInstance would not.
	st.be, err = st.f.BackendFor(st.name)
	if err != nil {
		beErr := err
		st.be, err = backend.AutoDetect()
		if err != nil {
			results = append(results, CheckResult{
				Name:    CheckNameBackend,
				Details: beErr.Error(),
				Hint:    "Ensure a supported virtualization backend is available",
			})
			st.aborted = true
			st.loadErr = err
			return results
		}
		// Diagnosing with a substitute backend is better than nothing, but the
		// user must know the results describe a different backend than the one
		// the instance was created with.
		results = append(results, CheckResult{
			Name: CheckNameBackend,
			Warn: true,
			Details: fmt.Sprintf("configured backend %q unavailable (%v); diagnosing with %q",
				st.inst.Backend, beErr, st.be.Name()),
			Hint: "results may not reflect the instance's real backend",
		})
	}
	return results
}

// checkResourceNames flags an instance still on the legacy resource-name
// scheme. An instance created by an older abox derives its host-global object
// names (domain/bridge/nwfilter) from the instance name alone, so on a shared
// host it can collide with another user's same-named instance. `abox start`
// upgrades it transparently; this check just surfaces the pending upgrade. Only
// meaningful on backends that namespace per user (libvirt) — the single-user
// macOS backends contribute nothing.
func checkResourceNames(st *runState) []CheckResult {
	if _, upgrades := st.be.(backend.ResourceNameUpgrader); !upgrades {
		return nil
	}
	return []CheckResult{resourceNamesResult(st.inst.UsesCurrentNames(), st.name)}
}

// resourceNamesResult grades the naming scheme. A pending upgrade is advisory,
// not a fault — the next `abox start` performs it automatically — so it warns
// (doctor still exits 0) rather than failing. Pure for testability.
func resourceNamesResult(onCurrent bool, instName string) CheckResult {
	result := CheckResult{Name: CheckNameNames, Passed: onCurrent}
	if !onCurrent {
		result.Warn = true
		result.Details = "instance uses the legacy shared-name scheme"
		result.Hint = fmt.Sprintf("run 'abox start %s' to upgrade it to per-user names", instName)
	}
	return result
}

func checkVMRunning(st *runState) CheckResult {
	state := st.be.VM().State(st.name)
	st.vmRunning = state == backend.VMStateRunning
	return vmRunningResult(state, st.name)
}

// vmRunningResult grades the VM state: running passes; a deliberate
// non-running state (stopped/shutdown/paused) is advisory — a stopped
// instance is healthy, and failing it would turn every health-gate script
// red overnight; crashed or unknown states are genuine failures. Pure for
// testability.
func vmRunningResult(state backend.VMState, instName string) CheckResult {
	result := CheckResult{Name: CheckNameVMRunning, Details: fmt.Sprintf("state: %s", state)}
	switch state {
	case backend.VMStateRunning:
		result.Passed = true
		return result
	case backend.VMStateStopped, backend.VMStateShutdown, backend.VMStatePaused:
		result.Warn = true
	case backend.VMStateCrashed, backend.VMStateUnknown:
		// Fail (the zero grade): a crash is a real fault, and a state the
		// backend cannot determine must not read as merely "not started".
	}
	result.Hint = fmt.Sprintf("Start the instance with 'abox start %s'", instName)
	return result
}

func checkBridgeActive(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameBridge, Passed: st.be.Network().IsActive(st.inst.Bridge)}
	if result.Passed {
		result.Details = st.inst.Bridge
	} else {
		result.Details = fmt.Sprintf("bridge %s is inactive", st.inst.Bridge)
		result.Hint = fmt.Sprintf("Try 'abox start %s' to recreate the network", st.name)
	}
	return result
}

func checkVMIP(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameVMIP}
	if !st.vmRunning {
		result.Skipped = true
		return result
	}
	// Guests are statically addressed (config.IPAddress, baked into cloud-init),
	// so this reports the configured static IP rather than probing the guest;
	// actual reachability is verified separately by the SSH check.
	// instance.GetIP falls back to the in-memory inst.IPAddress when the
	// backend lookup fails, so a transient read error cannot skip SSH and the
	// whole in-VM phase.
	ip, err := instance.GetIP(st.inst, st.be.VM())
	if err != nil {
		result.Details = err.Error()
		result.Hint = "instance config has no ip_address; recreate the instance to assign one"
		return result
	}
	result.Passed = true
	result.Details = ip
	st.vmIP = ip
	return result
}

// checkDiskLocation flags instances whose disk predates de-privileged storage.
// Such disks live under the root-owned LibvirtImagesDir, which abox can no
// longer manage unprivileged (qemu-img/RemoveAll run as the user).
func checkDiskLocation(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameDiskLocation, Passed: true, Details: st.paths.DiskDir}
	if config.IsLegacyStorage(st.inst, st.paths) {
		result.Passed = false
		result.Details = "disk is in the legacy root-owned location " + config.LibvirtImagesDir
		result.Hint = "this disk predates de-privileged storage and can't be managed unprivileged; run `abox migrate " + st.inst.Name + "` to move it under " + config.LibvirtStorageDir()
	}
	return result
}

// backendHostDiagnostics surfaces the backend's host-level findings (tooling,
// services, orphaned resources). Backends without the Diagnoser capability
// contribute nothing.
func backendHostDiagnostics(st *runState) []CheckResult {
	diag, ok := st.be.(backend.Diagnoser)
	if !ok {
		return nil
	}
	// Per the Diagnoser contract, nil means "could not determine" (orphan-style
	// comparisons must skip) while an empty non-nil slice means "no instances
	// configured" — so a successful empty listing is normalized to non-nil.
	known := st.instNames
	if st.instNamesErr != nil {
		known = nil
	} else if known == nil {
		known = []string{}
	}
	return resultsFromDiagnostics(diag.DiagnoseHost(context.Background(), known))
}

// backendInstanceDiagnostics surfaces the backend's per-instance findings
// (host routes, helper processes, crash evidence).
func backendInstanceDiagnostics(st *runState) []CheckResult {
	diag, ok := st.be.(backend.Diagnoser)
	if !ok {
		return nil
	}
	return resultsFromDiagnostics(diag.DiagnoseInstance(context.Background(), st.inst, st.vmRunning))
}

// resultsFromDiagnostics maps backend Diagnostics onto doctor CheckResults.
func resultsFromDiagnostics(diags []backend.Diagnostic) []CheckResult {
	results := make([]CheckResult, 0, len(diags))
	for _, d := range diags {
		r := CheckResult{Name: d.Name, Details: d.Details, Hint: d.Hint}
		switch d.Severity {
		case backend.DiagOK:
			r.Passed = true
		case backend.DiagWarn:
			r.Warn = true
		case backend.DiagSkip:
			r.Skipped = true
		case backend.DiagFail:
			// zero value already means failed
		}
		results = append(results, r)
	}
	return results
}

func checkDNSFilterState(st *runState) CheckResult {
	result, livePort, mode := checkDNSFilterGeneric(st.name, st.paths, st.inst.DNS.Port)
	st.dnsResult = result
	st.dnsLivePort = livePort
	st.dnsMode = mode
	return filterStateForVM(result, st.vmRunning, st.name)
}

func checkHTTPFilterState(st *runState) CheckResult {
	result, livePort := checkHTTPFilterGeneric(st.name, st.paths, st.inst.HTTP.Port)
	st.httpResult = result
	st.httpLivePort = livePort
	return filterStateForVM(result, st.vmRunning, st.name)
}

// filterStateForVM adjusts a filter-daemon result for the VM's state. `abox
// stop` kills the daemons, so for a non-running VM a down daemon is the
// expected state — grading it a failure would make doctor exit non-zero for
// every cleanly stopped instance, breaking the stopped-is-advisory contract.
// A daemon that outlived its VM is advisory. The raw result stays on runState:
// the consistency and allowlist checks cross-check the daemon itself,
// independent of the VM.
func filterStateForVM(result CheckResult, vmRunning bool, instName string) CheckResult {
	if vmRunning {
		return result
	}
	switch kind(result) {
	case kindFail:
		return CheckResult{Name: result.Name, Skipped: true, Details: detailVMNotRunning}
	case kindPass:
		return CheckResult{
			Name:    result.Name,
			Warn:    true,
			Details: result.Details + " — daemon running while the VM is not",
			Hint:    fmt.Sprintf("run 'abox stop %s' to shut the filters down cleanly", instName),
		}
	case kindWarn, kindSkip:
		// Already advisory or inapplicable; nothing to adjust.
	}
	return result
}

func checkSSHConnection(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameSSH}
	if !st.vmRunning || st.vmIP == "" {
		result.Skipped = true
		return result
	}
	if testSSH(st.paths, st.inst.GetUser(), st.vmIP) {
		result.Passed = true
		st.sshWorks = true
	} else {
		result.Details = "connection failed"
		result.Hint = "VM may still be booting, or SSH is not configured correctly"
	}
	return result
}

func checkGatewayPing(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameGateway}
	switch {
	case !st.sshWorks:
		result.Skipped = true
	case testGatewayPing(st.paths, st.inst.GetUser(), st.vmIP, st.inst.Gateway):
		result.Passed = true
		result.Details = st.inst.Gateway
	default:
		result.Details = "cannot reach gateway " + st.inst.Gateway
		result.Hint = "Check network configuration and " + filterRulesDesc
	}
	return result
}
