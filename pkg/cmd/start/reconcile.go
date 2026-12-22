package start

import (
	"fmt"
	"io"
	"os"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/mountutil"
	fwdshared "github.com/sandialabs/abox/pkg/cmd/forward/shared"
	mountshared "github.com/sandialabs/abox/pkg/cmd/mount/shared"
)

// Seams for testing reconcileUserResources in isolation: the real functions
// shell out to fusermount/sshfs/ssh and scan the process table, so tests swap
// these for fakes to exercise the state machine. Matches the var-seam pattern
// used for recoverDaemons in start.go.
var (
	mountStateFn        = mountutil.State
	unmountFn           = mountutil.Unmount
	mountFn             = mountshared.Mount
	findLiveTunnelPIDFn = fwdshared.FindLiveTunnelPID
	startTunnelFn       = fwdshared.StartTunnel
	terminateTunnelFn   = fwdshared.TerminateTunnelPID
)

// reconcileUserResources re-establishes the user-created SSHFS mounts
// (mounts.json) and SSH port forwards (forwards.json) recorded for the
// instance. `abox stop` leaves their sshfs/ssh processes to die with the VM, so
// after a restart the records point at dead PIDs and the mount points are stale
// ENOTCONN FUSE endpoints.
//
// Progress goes to w; warnings go to errOut (under `abox up`, the always-visible
// warning panel — the progress log is hidden on success, and the re-opened
// reverse-forward / allow_other warnings must not vanish with it).
//
// Every failure is a warning, never a fatal error: the instance itself started
// fine, and a record is always KEPT on failure — dropping it would lose the
// user's intent, and `abox mount remove` / `abox forward remove` remain the
// explicit cleanup paths.
//
// freshBoot is true when the VM was just started (not already running): any
// tunnel still alive then belongs to the previous boot — e.g. after a forced
// stop, ssh lingers until its keepalives expire — and is about to die, so it
// is replaced rather than adopted.
func reconcileUserResources(w, errOut io.Writer, inst *config.Instance, paths *config.Paths, freshBoot bool) {
	reconcileMounts(w, errOut, inst, paths)
	reconcileForwards(w, errOut, inst, paths, freshBoot)
}

// reconcileMounts walks the recorded mounts: a live mount is left alone, a
// stale (dead-endpoint) mount is force/lazy-unmounted first, and anything not
// mounted is re-established with its recorded flags.
//
// macOS note: a stale fuse-t mount may surface a different errno than ENOTCONN
// from lstat, in which case it reads as StateNotMounted here; the remount
// attempt then fails fast against the still-occupied mount point and is
// reported as a warning — never a fatal error.
func reconcileMounts(w, errOut io.Writer, inst *config.Instance, paths *config.Paths) {
	mounts, err := mountshared.GetMounts(paths.Instance)
	if err != nil {
		fmt.Fprintf(errOut, "  Warning: could not read mount records: %v\n", err)
		return
	}

	for _, m := range mounts {
		state, err := mountStateFn(m.LocalPath)
		if err != nil {
			fmt.Fprintf(errOut, "  Warning: could not check mount %s: %v\n", m.LocalPath, err)
			continue
		}
		switch state {
		case mountutil.StateMounted:
			continue // healthy, leave it alone
		case mountutil.StateStale:
			// Dead FUSE endpoint: detach it (force => lazy on Linux) before
			// mounting the path again.
			if err := unmountFn(m.LocalPath, true); err != nil {
				fmt.Fprintf(errOut, "  Warning: could not unmount stale mount %s: %v\n", m.LocalPath, err)
				continue
			}
		case mountutil.StateNotMounted:
			// Nothing to clean up; fall through to remount.
		}

		// Recreate the mount point if needed (0o700 restricts to owner, as
		// mount add does).
		if err := os.MkdirAll(m.LocalPath, 0o700); err != nil {
			fmt.Fprintf(errOut, "  Warning: could not create mount point %s: %v\n", m.LocalPath, err)
			continue
		}

		if err := mountFn(paths, inst.GetUser(), inst.IPAddress, m); err != nil {
			// Keep the record: the user asked for this mount, and `abox mount
			// remove` is the explicit way to retire it.
			fmt.Fprintf(errOut, "  Warning: could not re-establish mount %s: %v\n", m.LocalPath, err)
			continue
		}
		if m.AllowOther {
			// allow_other exposes the guest's files to every local user; make
			// its automatic re-opening impossible to miss.
			fmt.Fprintf(errOut, "  Warning: re-opened allow_other mount %s:%s at %s (visible to other local users)\n", inst.Name, m.RemotePath, m.LocalPath)
			continue
		}
		fmt.Fprintf(w, "  Re-established mount %s:%s at %s\n", inst.Name, m.RemotePath, m.LocalPath)
	}
}

// reconcileForwards walks the recorded port forwards: a tunnel found live by
// cmdline match is kept (its recorded PID corrected if it moved) unless
// freshBoot, in which case it is killed and replaced; a dead one is restarted
// with a fresh PID recorded.
func reconcileForwards(w, errOut io.Writer, inst *config.Instance, paths *config.Paths, freshBoot bool) {
	forwards, err := fwdshared.LoadForwards(paths.Instance)
	if err != nil {
		fmt.Fprintf(errOut, "  Warning: could not read forward records: %v\n", err)
		return
	}

	for _, f := range forwards.Forwards {
		reconcileForward(w, errOut, inst, paths, f, freshBoot)
	}
}

// reconcileForward applies the reconcileForwards policy to a single recorded
// forward.
func reconcileForward(w, errOut io.Writer, inst *config.Instance, paths *config.Paths, f fwdshared.ForwardEntry, freshBoot bool) {
	pid, ok, err := findLiveTunnelPIDFn(inst.GetUser(), inst.IPAddress, f)
	if err != nil {
		// Can't tell whether the tunnel is live; starting another could
		// duplicate it.
		fmt.Fprintf(errOut, "  Warning: could not check forward for host port %d: %v\n", f.HostPort, err)
		return
	}
	if ok && freshBoot {
		// Exact argv + uid + target match (see FindLiveTunnelPID), so pid
		// is this forward's own pre-boot tunnel.
		if err := terminateTunnelFn(pid, inst.GetUser(), inst.IPAddress, f); err != nil {
			fmt.Fprintf(errOut, "  Warning: could not stop stale tunnel (pid %d) for host port %d: %v\n", pid, f.HostPort, err)
			return
		}
		ok = false
	}
	if ok {
		if pid == f.PID {
			return // tunnel alive and record accurate
		}
		// Tunnel alive under a different PID (record went stale).
		if err := fwdshared.UpdateForwardPID(paths.Instance, f.HostPort, pid); err != nil {
			fmt.Fprintf(errOut, "  Warning: could not update forward record for host port %d: %v\n", f.HostPort, err)
		}
		return
	}

	pid, err = startTunnelFn(paths, inst.GetUser(), inst.IPAddress, f)
	if err != nil {
		// Keep the record: `abox forward remove` is the explicit cleanup.
		fmt.Fprintf(errOut, "  Warning: could not re-establish forward for host port %d: %v\n", f.HostPort, err)
		return
	}
	if err := fwdshared.UpdateForwardPID(paths.Instance, f.HostPort, pid); err != nil {
		fmt.Fprintf(errOut, "  Warning: could not update forward record for host port %d: %v\n", f.HostPort, err)
	}
	if f.Reverse {
		// A reverse forward lets the guest reach a host service; flag its
		// automatic re-opening rather than reporting it like a plain forward.
		fmt.Fprintf(errOut, "  Warning: re-opened reverse forward guest:%d -> host:%d (pid %d); the guest can reach this host port\n", f.GuestPort, f.HostPort, pid)
	} else {
		fmt.Fprintf(w, "  Re-established forward localhost:%d -> guest:%d (pid %d)\n", f.HostPort, f.GuestPort, pid)
	}
}

// warnSkippedReconcile tells the user their recorded mounts/forwards were NOT
// re-established, and why: the guest never became reachable over SSH
// (attempting sshfs/ssh against an unreachable guest would hang the start), or
// --no-wait meant nobody waited for it. Silent when there is nothing recorded.
func warnSkippedReconcile(w io.Writer, paths *config.Paths, noWait bool) {
	mounts, mErr := mountshared.GetMounts(paths.Instance)
	forwards, fErr := fwdshared.LoadForwards(paths.Instance)
	// An unreadable records file counts as "may have records": a spurious
	// heads-up beats silently skipping re-establishment.
	if mErr == nil && fErr == nil && len(mounts)+len(forwards.Forwards) == 0 {
		return
	}
	if noWait {
		fmt.Fprintln(w, "  Warning: --no-wait: recorded mounts/forwards were not re-established; run `abox start` again once the instance has booted")
		return
	}
	fmt.Fprintln(w, "  Warning: instance not reachable over SSH; skipping re-establishment of recorded mounts/forwards")
}
