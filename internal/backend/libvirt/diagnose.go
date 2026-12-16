//go:build linux

package libvirt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/monitor"
	"github.com/sandialabs/abox/internal/privilege"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/internal/virsh"
)

// Compile-time assertion: the libvirt backend contributes doctor diagnostics.
var _ backend.Diagnoser = (*Backend)(nil)

// Names for the libvirt diagnostics. The host prerequisites (libvirtd, the
// libvirt group, /dev/kvm) are the three most common "instance won't start"
// causes; this user's orphaned domains/networks and a mute monitor daemon are the
// documented manual-triage cases from docs/troubleshooting.md.
const (
	diagNameLibvirtd     = "libvirtd reachable"
	diagNameLibvirtGroup = "libvirt group membership"
	diagNameKVM          = "/dev/kvm available"
	diagNameOrphans      = "Orphaned libvirt resources"
	diagNameMonitor      = "Monitor daemon"
)

// virshDiagTimeout bounds each virsh-backed probe. The Diagnoser contract
// requires bounded probes, virsh carries no context support, and the classic
// libvirtd failure mode — a daemon that accepts the socket but never answers
// (wedged on a stuck storage pool) — would otherwise hang the very diagnostic
// built to detect it.
const virshDiagTimeout = 10 * time.Second

// bounded runs probe under virshDiagTimeout (and ctx), converting expiry into
// a failure diagnostic. A timed-out probe's goroutine is abandoned mid-virsh;
// acceptable in a short-lived CLI.
func bounded(ctx context.Context, name string, probe func() backend.Diagnostic) backend.Diagnostic {
	ch := make(chan backend.Diagnostic, 1)
	go func() { ch <- probe() }()
	select {
	case d := <-ch:
		return d
	case <-time.After(virshDiagTimeout):
	case <-ctx.Done():
	}
	return backend.Diagnostic{
		Name:     name,
		Severity: backend.DiagFail,
		Details:  "probe timed out after " + virshDiagTimeout.String(),
		Hint:     "libvirtd may be hung; check `systemctl status libvirtd`",
	}
}

// DiagnoseHost reports the libvirt host prerequisites and this user's orphaned
// domains/networks left behind by removed instances. All probes are read-only,
// unprivileged virsh/stat calls; the virsh-backed ones are time-bounded.
//
// When libvirtd does not answer, the orphan scan is skipped rather than run:
// its listings would talk to the same unresponsive daemon and each wait out
// another full timeout, doubling doctor's latency in exactly the hung-daemon
// case the bounding exists for.
func (b *Backend) DiagnoseHost(ctx context.Context, knownInstances []string) []backend.Diagnostic {
	libvirtd := bounded(ctx, diagNameLibvirtd, diagnoseLibvirtd)
	group := diagnoseLibvirtGroup(privilege.InLibvirtGroup(), libvirtd.Severity == backend.DiagOK)
	diags := []backend.Diagnostic{libvirtd, group, probeKVM()}

	if libvirtd.Severity == backend.DiagFail {
		// Both listings are known to fail: orphanDiagnostic's own
		// "libvirt not reachable" skip.
		unreachable := errors.New(libvirtd.Details)
		return append(diags, orphanDiagnostic(nil, unreachable, nil, unreachable, knownInstances, os.Getuid()))
	}
	return append(diags, bounded(ctx, diagNameOrphans, func() backend.Diagnostic {
		return diagnoseOrphans(knownInstances)
	}))
}

// DiagnoseInstance reports per-instance backend health. For libvirt the only
// backend-specific per-instance concern beyond the generic VM/bridge checks is
// the Tetragon monitor daemon (virtio-serial is libvirt-only).
func (b *Backend) DiagnoseInstance(_ context.Context, inst *config.Instance, vmRunning bool) []backend.Diagnostic {
	return []backend.Diagnostic{diagnoseMonitor(inst, vmRunning)}
}

// diagnoseLibvirtd reports whether the system libvirt daemon answers. A
// missing virsh binary is doctor's required-tools check's concern; here it
// just surfaces as a connection failure.
func diagnoseLibvirtd() backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameLibvirtd}

	if err := virsh.ConnectionOK(); err != nil {
		d.Severity = backend.DiagFail
		d.Details = err.Error()
		d.Hint = "check the daemon with `systemctl status libvirtd` and start it with `systemctl start libvirtd`"
		return d
	}
	d.Severity = backend.DiagOK
	return d
}

// diagnoseLibvirtGroup reports whether the user can talk to qemu:///system
// without escalation. Membership of a group literally named "libvirt" is the
// common way, but not the only one: polkit rules, root, or the older "libvirtd"
// group name also work. So when the libvirtd probe — which already connects to
// qemu:///system as this user — succeeded, missing membership is only a
// warning; it is a failure only when the connection itself is also failing.
// Pure for testability.
func diagnoseLibvirtGroup(inGroup, libvirtdReachable bool) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameLibvirtGroup}
	if inGroup {
		d.Severity = backend.DiagOK
		return d
	}
	if libvirtdReachable {
		d.Severity = backend.DiagWarn
		d.Details = "current user is not in the 'libvirt' group, but qemu:///system is reachable (polkit or another group grants access)"
		d.Hint = "no action needed if instances start; otherwise run `sudo usermod -aG libvirt $USER` and log in again"
		return d
	}
	d.Severity = backend.DiagFail
	d.Details = "current user is not in the 'libvirt' group"
	d.Hint = "run `sudo usermod -aG libvirt $USER`, then log in again"
	return d
}

// kvmDevice is the KVM device node probed by doctor.
const kvmDevice = "/dev/kvm"

// probeKVM stats and access-checks /dev/kvm for gradeKVM.
func probeKVM() backend.Diagnostic {
	_, statErr := os.Stat(kvmDevice)
	exists := statErr == nil
	userAccessible := exists && unix.Access(kvmDevice, unix.R_OK|unix.W_OK) == nil
	return gradeKVM(exists, userAccessible)
}

// gradeKVM reports whether hardware virtualization is usable. abox always runs
// guests through qemu:///system, where libvirtd opens /dev/kvm as its own qemu
// user, so only a missing device blocks VM startup. Whether the invoking user
// can open the node is informational: missing kvm-group membership does break
// the Tetragon monitor socket, but the monitor diagnostic grades that itself
// (naming the socket's owning group). Pure for testability.
func gradeKVM(exists, userAccessible bool) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameKVM}
	if !exists {
		d.Severity = backend.DiagFail
		d.Details = kvmDevice + " does not exist"
		d.Hint = "enable virtualization in BIOS/firmware and load the kvm module (`modprobe kvm_intel` / `kvm_amd`)"
		return d
	}
	d.Severity = backend.DiagOK
	if !userAccessible {
		d.Details = "present; opened by libvirt's qemu user (not accessible to you, which qemu:///system does not need)"
	}
	return d
}

// diagnoseOrphans flags this user's libvirt domains (and their networks) that
// belong to no configured instance — leftovers from interrupted removals that
// keep names and subnets reserved.
func diagnoseOrphans(knownInstances []string) backend.Diagnostic {
	nets, nerr := virsh.AllNetworkNames()
	doms, derr := virsh.AllDomainNames()
	return orphanDiagnostic(nets, nerr, doms, derr, knownInstances, os.Getuid())
}

// orphanDiagnostic grades the orphan scan for the user uid. A single failed
// listing never yields a plain OK: the unlistable category is reported as a
// warning so a transient virsh failure cannot silently hide orphans.
//
// qemu:///system is shared by every user on the host, so only objects that
// provably belong to uid are ever named — the cleanup hint must never point at
// another user's VM. See orphanedDomains and orphanedNetworks for the
// attribution rules. Pure for testability.
func orphanDiagnostic(nets []string, nerr error, doms []string, derr error, known []string, uid int) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameOrphans}
	if known == nil {
		// Per the Diagnoser contract, nil means the instance list could not be
		// determined. Comparing against it would flag every live instance's
		// resources as orphans — with a hint telling the user to delete them.
		d.Severity = backend.DiagSkip
		d.Details = "instance list unavailable; cannot tell orphans from live instances"
		return d
	}
	if nerr != nil && derr != nil {
		// libvirtd unreachable; the reachability diagnostic already reports it.
		d.Severity = backend.DiagSkip
		d.Details = "libvirt not reachable"
		return d
	}

	// Networks are attributed through their orphan domain, so a failed domain
	// listing yields neither.
	orphanInsts := orphanedDomains(doms, known, uid)
	orphanDoms := make([]string, 0, len(orphanInsts))
	for _, inst := range orphanInsts {
		orphanDoms = append(orphanDoms, config.DomainNameFor(uid, inst))
	}
	orphanNets := orphanedNetworks(nets, orphanInsts, uid)

	var parts []string
	if len(orphanNets) > 0 {
		parts = append(parts, "networks: "+strings.Join(orphanNets, ", "))
	}
	if len(orphanDoms) > 0 {
		parts = append(parts, "domains: "+strings.Join(orphanDoms, ", "))
	}
	if nerr != nil {
		parts = append(parts, "networks could not be listed: "+nerr.Error())
	}
	if derr != nil {
		parts = append(parts, "domains could not be listed: "+derr.Error())
	}

	if len(parts) == 0 {
		d.Severity = backend.DiagOK
		return d
	}
	d.Severity = backend.DiagWarn
	d.Details = strings.Join(parts, "; ")
	if len(orphanDoms) > 0 || len(orphanNets) > 0 {
		d.Hint = "leftovers from removed instances; clean up with " + orphanCleanupCommands(orphanDoms, orphanNets)
	}
	return d
}

// orphanCleanupCommands spells out the exact virsh commands for the orphans
// found, so the hint never asks the user to fill in a name themselves.
func orphanCleanupCommands(doms, nets []string) string {
	cmds := make([]string, 0, len(doms)+len(nets))
	for _, dom := range doms {
		// destroy first: undefining a still-running domain only makes it
		// transient, leaving the VM running untracked. ";" because destroy
		// errors on a domain that is already shut off.
		cmds = append(cmds, "`virsh -c qemu:///system destroy "+dom+"; virsh -c qemu:///system undefine "+dom+"`")
	}
	for _, n := range nets {
		cmds = append(cmds, "`virsh -c qemu:///system net-destroy "+n+" && virsh -c qemu:///system net-undefine "+n+"`")
	}
	return strings.Join(cmds, ", ")
}

// orphanedDomains returns the instance names of uid's per-user domains
// (config.DomainNameFor: "abox-<uid>-<name>") that match no known instance.
// Every other domain is ignored: another user's per-user domains, and legacy
// "abox-<name>" domains, whose names carry no owner. Instance names must start
// with a letter, so a legacy name can never parse as a per-user one. Pure for
// testability.
func orphanedDomains(domains, knownInstances []string, uid int) []string {
	prefix := fmt.Sprintf("abox-%d-", uid)
	var orphans []string
	for _, dom := range domains {
		inst, ok := strings.CutPrefix(dom, prefix)
		if !ok || inst == "" {
			continue
		}
		if !slices.Contains(knownInstances, inst) {
			orphans = append(orphans, inst)
		}
	}
	return orphans
}

// orphanedNetworks returns the networks that belong to uid's orphaned
// instances (config.GenerateBridgeName — a network is named after its bridge).
// Bridge names are a one-way hash of (uid, name), so a network can only be
// attributed through a known instance name; an orphaned network whose domain
// is already gone is therefore not detected, rather than risk naming another
// user's network. Pure for testability.
func orphanedNetworks(networks, orphanInstances []string, uid int) []string {
	var orphans []string
	for _, inst := range orphanInstances {
		if bridge := config.GenerateBridgeName(uid, inst); slices.Contains(networks, bridge) {
			orphans = append(orphans, bridge)
		}
	}
	return orphans
}

// diagnoseMonitor reports Tetragon monitor-daemon health for an instance. The
// documented silent failure is a monitor.sock owned by a QEMU group the user is
// not in: the daemon connects nothing and "Events logged" stays 0.
func diagnoseMonitor(inst *config.Instance, vmRunning bool) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameMonitor}
	if !inst.Monitor.Enabled {
		d.Severity = backend.DiagSkip
		d.Details = "monitoring disabled"
		return d
	}
	if !vmRunning {
		d.Severity = backend.DiagSkip
		d.Details = "VM not running"
		return d
	}

	paths, err := config.GetPaths(inst.Name)
	if err != nil {
		d.Severity = backend.DiagFail
		d.Details = err.Error()
		return d
	}

	client, err := monitor.Dial(paths.MonitorRPCSocket)
	if err != nil {
		d.Severity = backend.DiagFail
		d.Details = "monitor daemon RPC not answering: " + err.Error()
		d.Hint = "check " + paths.MonitorServiceLog + "; restart with 'abox stop " + inst.Name + " && abox start " + inst.Name + "'"
		return d
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := monitor.ClientContext()
	defer cancel()
	status, err := client.RPCClient().Status(ctx, &rpc.Empty{})
	if err != nil {
		d.Severity = backend.DiagFail
		d.Details = "monitor status query failed: " + err.Error()
		d.Hint = "check " + paths.MonitorServiceLog
		return d
	}

	// The virtio-serial socket's group ownership explains the documented silent
	// failure (socket owned by a QEMU group the user is not in). A failed probe
	// leaves access nil: the grader then just can't offer the usermod hint.
	var access *privilege.SocketGroupAccess
	if a, err := privilege.CheckSocketGroupAccess(paths.MonitorSocket); err == nil {
		access = &a
	}
	return monitorStatusDiagnostic(inst.Name, paths, status, access)
}

// monitorStatusDiagnostic grades a monitor daemon's Status reply. The daemon's
// own connection state (monitor.ConnectionState) is authoritative: a daemon that
// is not connected to the virtio-serial socket captures nothing, no matter how
// many events it logged before it disconnected. Only when the daemon predates
// the connected field does the grader fall back to the event count. access is
// the socket's group ownership, or nil when it could not be determined. Pure for
// testability.
func monitorStatusDiagnostic(name string, paths *config.Paths, status *rpc.MonitorStatus, access *privilege.SocketGroupAccess) backend.Diagnostic {
	d := backend.Diagnostic{Name: diagNameMonitor}
	notMember := access != nil && !access.IsMember
	groupHint := func() string {
		return fmt.Sprintf("run `sudo usermod -aG %s $USER`, log in again, then 'abox stop %s && abox start %s'", access.Group, name, name)
	}

	switch monitor.ConnectionState(status) {
	case monitor.ConnDisconnected:
		d.Severity = backend.DiagFail
		d.Details = "daemon is running but NOT connected to the virtio-serial socket; no events are being captured"
		if e := status.GetLastConnectError(); e != "" {
			d.Details += " (last error: " + e + ")"
		}
		if notMember {
			d.Details += fmt.Sprintf("; %s is owned by group %q which this user is not in", paths.MonitorSocket, access.Group)
			d.Hint = groupHint()
		} else {
			d.Hint = "check 'abox monitor logs " + name + " --service' (" + paths.MonitorServiceLog + ")"
		}
		return d

	case monitor.ConnConnected:
		if status.GetEventsLogged() == 0 {
			d.Severity = backend.DiagWarn
			d.Details = "connected to the VM but no events logged yet (VM may be freshly booted)"
			d.Hint = "if this persists, check 'sudo systemctl status tetragon abox-monitor' inside the VM"
			return d
		}
		d.Severity = backend.DiagOK
		d.Details = fmt.Sprintf("connected; %d events logged", status.GetEventsLogged())
		return d

	case monitor.ConnUnknown:
		// Daemon predates the connected field: grade on the event count, as
		// before. Zero events with the socket owned by a foreign group is the
		// documented silent failure.
		if status.GetEventsLogged() == 0 {
			if notMember {
				d.Severity = backend.DiagFail
				d.Details = fmt.Sprintf("no events logged; %s is owned by group %q which this user is not in", paths.MonitorSocket, access.Group)
				d.Hint = groupHint()
				return d
			}
			d.Severity = backend.DiagWarn
			d.Details = "no events logged yet, and the daemon predates connection reporting"
			d.Hint = "restart the instance to upgrade the monitor daemon: 'abox stop " + name + " && abox start " + name + "'"
			return d
		}
		d.Severity = backend.DiagOK
		d.Details = fmt.Sprintf("%d events logged (connection state unknown: daemon predates this abox version)", status.GetEventsLogged())
		return d
	}
	// Unreachable: ConnectionState is exhaustive. Fail closed regardless.
	d.Severity = backend.DiagFail
	d.Details = "unrecognized monitor connection state"
	return d
}
