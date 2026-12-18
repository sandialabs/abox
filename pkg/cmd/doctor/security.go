package doctor

import (
	"context"

	"github.com/sandialabs/abox/internal/backend"
)

// The security phase grades egress enforcement — the findings most worth
// failing doctor over, since a missing filter or dead DNS redirect means guest
// traffic bypasses the allowlist. These used to be informational text in the
// plain runner only; running them from the registry makes them graded,
// exit-code-affecting, and identical in both runners.
//
// Both checks skip for a stopped VM: egress rules are applied at start and
// removed at stop, so their absence is the healthy state then.

// checkEgressDefined verifies the backend's egress filter (nwfilter on Linux,
// pf anchor on macOS) is defined for the instance. Unprivileged.
func checkEgressDefined(st *runState) CheckResult {
	ec := st.be.EgressController()
	if skip, ok := egressSkip(CheckNameEgressDefined, ec, st.vmRunning); ok {
		return skip
	}
	defined, err := ec.Verify(context.Background(), st.inst)
	return egressDefinedResult(st.name, defined, err)
}

// egressDefinedResult grades the Verify outcome. Pure for testability.
func egressDefinedResult(instName string, defined bool, err error) CheckResult {
	result := CheckResult{Name: CheckNameEgressDefined}
	switch {
	case err != nil:
		result.Warn = true
		result.Details = "could not verify: " + err.Error()
		result.Hint = errHintOf(err)
	case defined:
		result.Passed = true
		result.Details = egressFilterName + " defined"
	default:
		result.Details = egressFilterName + " not defined"
		result.Hint = "run 'abox start " + instName + "' to re-apply egress enforcement"
	}
	return result
}

// checkEgressEnforced verifies the DNS redirect that forces guest traffic
// through the filters is live. May consult the privilege helper but never
// prompts: non-interactive privilege is forced on non-TTYs here and
// unconditionally by the TUI runner (a sudo prompt would corrupt the screen).
func checkEgressEnforced(st *runState) CheckResult {
	ec := st.be.EgressController()
	if skip, ok := egressSkip(CheckNameEgressEnforced, ec, st.vmRunning); ok {
		return skip
	}
	st.f.SetNonInteractivePrivilegeFromTTY()
	enforced, err := ec.VerifyEnforced(context.Background(), st.inst)
	return egressEnforcedResult(st.name, enforced, err, enforcementAuthoritative(ec))
}

// egressEnforcedResult grades the VerifyEnforced outcome. An error is a warn,
// not a fail: on a host where only interactive escalation is available the
// check cannot see the kernel state, which is not evidence of a problem.
// Pure for testability.
func egressEnforcedResult(instName string, enforced bool, err error, authoritative bool) CheckResult {
	result := CheckResult{Name: CheckNameEgressEnforced}
	switch {
	case err != nil:
		result.Warn = true
		result.Details = "could not verify: " + err.Error()
		result.Hint = errHintOf(err)
	case enforced && !authoritative:
		// The controller reports VerifyEnforced from a best-effort applied-marker,
		// not a live kernel query (macOS pf). The marker survives `pfctl -d` and
		// `pfctl -F all`, so it is not evidence enforcement is in force: grade it
		// a warning, never a pass, so doctor does not report healthy while pf
		// may be off.
		result.Warn = true
		result.Details = "abox marker present; live pf state not verified"
		result.Hint = "confirm pf is enabled and the instance anchor is loaded: sudo pfctl -s info | head -1; sudo pfctl -a abox -sA"
	case enforced:
		result.Passed = true
		result.Details = dnsRedirectMechanism + " active"
	default:
		result.Details = "NOT active (" + dnsRedirectMechanism + " missing)"
		result.Hint = "guest traffic is not forced through the filters; run 'abox start " + instName + "' to re-apply"
	}
	return result
}

// egressSkip returns the shared skip result for the security checks: the
// backend has no egress controller, or the VM is not running (rules are
// applied at start and removed at stop, so absence is healthy then).
func egressSkip(name string, ec backend.EgressController, vmRunning bool) (CheckResult, bool) {
	switch {
	case ec == nil:
		return CheckResult{Name: name, Skipped: true, Details: "unsupported on this backend"}, true
	case !vmRunning:
		return CheckResult{Name: name, Skipped: true, Details: detailVMNotRunning}, true
	}
	return CheckResult{}, false
}

// enforcementAuthoritative reports whether ec.VerifyEnforced reflects live
// kernel/firewall state. A controller that does not implement
// backend.EnforcementAuthority is treated as authoritative (the Linux iptables
// path verifies against the kernel); macOS pf controllers implement it and
// report false (marker-based).
func enforcementAuthoritative(ec backend.EgressController) bool {
	if ea, ok := ec.(backend.EnforcementAuthority); ok {
		return ea.EnforcementIsAuthoritative()
	}
	return true
}
