//go:build darwin

package vfkit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/netroute"
	"github.com/sandialabs/abox/internal/privilege"
	"github.com/sandialabs/abox/internal/vfkit"
	"github.com/sandialabs/abox/internal/vmnethelper"
)

// Compile-time assertion: the vfkit backend contributes doctor diagnostics.
var _ backend.Diagnoser = (*Backend)(nil)

// Names for the vfkit diagnostics. On macOS the egress path depends on the
// abox pf anchors being wired into /etc/pf.conf, and a running instance
// depends on host state no other check watches (the route to the guest's
// gateway, the vfkit/vmnet-helper process pair). Surfacing them in
// `abox doctor` turns the most common failures into actionable diagnostics.
// Tool presence (vfkit, vmnet-helper, qemu-img, xorriso) is NOT probed here:
// doctor's required-tools check covers it via the checkdeps resolvers, which
// know the off-PATH install locations and version floors.
const (
	diagNamePfAnchors = "PF anchors wired"
	diagNameHostRoute = "Host route to gateway"
	diagNameVMProcess = "VM process health"
)

// DiagnoseHost reports the vfkit host prerequisites. All probes are read-only
// and unprivileged. The vfkit backend has no host-wide resources that outlive
// an instance (each vmnet-helper is per-instance and checked by
// DiagnoseInstance), so knownInstances is unused.
func (b *Backend) DiagnoseHost(_ context.Context, _ []string) []backend.Diagnostic {
	return []backend.Diagnostic{diagnosePfAnchors()}
}

// DiagnoseInstance reports per-instance host-side health: whether the host can
// still route to the guest's gateway (a VPN connect/teardown can silently steal
// or remove the vmnet route after boot — the probe that turns an "ssh hangs
// forever" into a one-line diagnosis), and whether the vfkit/vmnet-helper
// process pair is consistent (an orphaned helper makes the next start hang).
func (b *Backend) DiagnoseInstance(_ context.Context, inst *config.Instance, vmRunning bool) []backend.Diagnostic {
	return []backend.Diagnostic{
		diagnoseHostRoute(inst, vmRunning),
		diagnoseVMProcess(inst),
	}
}

// diagnoseHostRoute verifies the guest's gateway IP still lives on a host
// bridge interface while the VM runs. Allocation probes routes only at create
// time and the gateway reconciliation guard only at start, so this is the only
// check that catches a VPN rewriting the routing table mid-session.
func diagnoseHostRoute(inst *config.Instance, vmRunning bool) backend.Diagnostic {
	if !vmRunning {
		return backend.Diagnostic{Name: diagNameHostRoute, Severity: backend.DiagSkip}
	}

	// Bounded: BridgeInterfaceForGateway retries ~1s on failure (sized for
	// startup races); a genuinely missing route costs the full window. The
	// route lookup runs only on failure, to name what stole the subnet.
	iface, ifaceErr := vmnethelper.BridgeInterfaceForGateway(inst.Gateway)
	var route netroute.Route
	var routeErr error
	if ifaceErr != nil {
		route, routeErr = netroute.RouteForIP(inst.Gateway)
	}
	recorded, _ := inst.BackendConfig[config.BackendKeyBridge].(string)
	d := hostRouteDiagnostic(inst.Gateway, iface, ifaceErr, route, routeErr, recorded, inst.Name)
	if d.Severity != backend.DiagOK || inst.IPAddress == "" {
		return d
	}
	// The bridge holding the gateway address does not prove host->guest
	// traffic reaches it: a VPN can install a more specific route (e.g. a /25
	// via utunN) over part of the subnet while the bridge keeps the gateway IP.
	// Ask the routing table where the guest's own address goes.
	guestRoute, guestErr := netroute.RouteForIP(inst.IPAddress)
	return guestRouteDiagnostic(d, inst.IPAddress, guestRoute, guestErr, inst.Name)
}

// guestRouteDiagnostic refines an OK host-route result with the routing-table
// lookup for the guest IP: a route for the guest via any interface other than
// the live bridge means host traffic to the guest is diverted. A failed lookup
// leaves the result unchanged (the gateway check already passed and `route
// get` is advisory here). Pure for testability.
func guestRouteDiagnostic(d backend.Diagnostic, guestIP string, route netroute.Route, routeErr error, instName string) backend.Diagnostic {
	if d.Severity != backend.DiagOK {
		return d
	}
	if routeErr != nil {
		// The gateway check passed but the guest route could not be
		// verified: cannot-verify is advisory, not a pass.
		d.Severity = backend.DiagWarn
		d.Details += fmt.Sprintf(" (could not verify the route to guest %s: %v)", guestIP, routeErr)
		return d
	}
	if route.Interface == "" || route.Interface == d.Details {
		return d
	}
	d.Severity = backend.DiagFail
	d.Details = fmt.Sprintf("guest %s routed via %s (%s), not bridge %s", guestIP, route.Interface, route.Destination, d.Details)
	if strings.HasPrefix(route.Interface, "utun") {
		d.Details += " — a VPN claims part of this subnet"
	}
	d.Hint = fmt.Sprintf("a VPN or other route shadows the guest address; disconnect it, or recreate %s with a different --subnet", instName)
	return d
}

// hostRouteDiagnostic grades the host-route probe outcome. Pure for
// testability; route/routeErr are consulted only when ifaceErr is set.
func hostRouteDiagnostic(gateway, iface string, ifaceErr error, route netroute.Route, routeErr error, recordedBridge, instName string) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameHostRoute}
	if ifaceErr != nil {
		d.Severity = backend.DiagFail
		d.Details = fmt.Sprintf("no bridge interface owns gateway %s", gateway)
		if routeErr == nil {
			d.Details = fmt.Sprintf("gateway %s routed via %s (%s), not a vmnet bridge", gateway, route.Interface, route.Destination)
			if strings.HasPrefix(route.Interface, "utun") {
				d.Details += " — a VPN claims this subnet"
			}
		}
		d.Hint = fmt.Sprintf("a VPN likely removed or shadowed the vmnet route; run 'abox stop %s && abox start %s' to recreate it (or recreate with a different --subnet)", instName, instName)
		return d
	}

	d.Severity = backend.DiagOK
	d.Details = iface

	// The bridge recorded at start scopes the per-instance pf rules; drift means
	// those rules no longer apply to the live interface. In particular the
	// interface-scoped `block drop quick on <bridge> inet6 all` is the ONLY rule
	// closing vmnet's NAT66 IPv6 path, so drift leaves guest IPv6 egress
	// unfiltered: a security failure, not a warning.
	if recordedBridge != "" && recordedBridge != iface {
		d.Severity = backend.DiagFail
		d.Details = fmt.Sprintf("live bridge %s differs from recorded %s; the pf IPv6 block no longer applies", iface, recordedBridge)
		d.Hint = fmt.Sprintf("guest IPv6 egress may be unfiltered; run 'abox restart %s' to re-apply pf rules to the live bridge", instName)
	}
	return d
}

// diagnoseVMProcess cross-checks the vfkit and vmnet-helper process pair.
// vmnet-helper does not auto-exit when vfkit dies; the orphan holds the pinned
// subnet/interface-id and makes the next start hang (see reclaimOrphanedHelper).
func diagnoseVMProcess(inst *config.Instance) backend.Diagnostic {
	vfkitPID := vfkitPIDFile(inst.Name)
	vfkitAlive := vfkit.IsRunning(vfkitPID)
	helperAlive := vmnethelper.IsRunning(vmnetHelperPIDFile(inst.Name))

	// The stale-PID probe and log tail apply only to the both-dead branch
	// (mirrors VMManager.State's crashed detection); gather them lazily.
	stalePID := false
	var logTail string
	if !vfkitAlive && !helperAlive {
		if _, err := os.Stat(vfkitPID); err == nil {
			stalePID = true
			if _, paths, err := loadInstanceState(inst.Name); err == nil {
				logTail = vfkit.LogTail(filepath.Join(paths.LogsDir, "vfkit.log"), vfkitLogTailLines)
			}
		}
	}
	return vmProcessDiagnostic(vfkitAlive, helperAlive, stalePID, logTail, inst.Name)
}

// vmProcessDiagnostic grades the process-pair state. Pure for testability.
func vmProcessDiagnostic(vfkitAlive, helperAlive, stalePIDFile bool, logTail, instName string) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameVMProcess}
	switch {
	case vfkitAlive && helperAlive:
		d.Severity = backend.DiagOK
		d.Details = "vfkit and vmnet-helper running"
	case !vfkitAlive && helperAlive:
		d.Severity = backend.DiagFail
		d.Details = "vmnet-helper is running but vfkit is not (orphaned helper from a crash)"
		d.Hint = fmt.Sprintf("the orphan holds this instance's network and the next start would hang; run 'abox stop %s' to clean it up", instName)
	case vfkitAlive && !helperAlive:
		d.Severity = backend.DiagFail
		d.Details = "vfkit is running but vmnet-helper is not — the VM has no network"
		d.Hint = fmt.Sprintf("run 'abox stop %s && abox start %s'", instName, instName)
	case stalePIDFile:
		d.Severity = backend.DiagFail
		d.Details = "VM crashed (stale vfkit PID file)"
		if logTail != "" {
			d.Details += "\nvfkit.log:\n" + logTail
		}
		d.Hint = fmt.Sprintf("run 'abox start %s' to restart it", instName)
	default:
		d.Severity = backend.DiagSkip
		d.Details = "VM not running"
	}
	return d
}

// diagnosePfAnchors reports whether the abox rdr/filter anchor references are
// present in /etc/pf.conf. When absent it distinguishes an auto-wireable stock
// pf.conf (the next `abox start` fixes it) from a customized one that needs a
// manual edit.
func diagnosePfAnchors() backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNamePfAnchors}

	wired, err := privilege.HasAnchorReferences(privilege.PfconfDefaultPath)
	if err != nil {
		// Cannot-verify is not evidence of a problem: warn (exit code
		// unaffected), matching the egress checks' unverifiable grading.
		d.Severity = backend.DiagWarn
		d.Details = "cannot verify: " + privilege.PfconfDefaultPath + ": " + err.Error()
		d.Hint = "check the file's permissions; `abox start` wires the anchors when needed"
		return d
	}
	if wired {
		d.Severity = backend.DiagOK
		d.Details = "abox anchors referenced in " + privilege.PfconfDefaultPath
		return d
	}

	d.Severity = backend.DiagFail
	d.Details = "abox anchors not yet referenced in " + privilege.PfconfDefaultPath
	if canWire, wErr := privilege.CanAutoWireAnchors(privilege.PfconfDefaultPath); wErr == nil && canWire {
		d.Hint = "the next `abox start` will wire them automatically"
	} else {
		d.Hint = "customized pf.conf: add `rdr-anchor \"abox/*\"` and `anchor \"abox/*\"` manually"
	}
	return d
}
