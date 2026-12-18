package stop

import (
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/daemon"
	"github.com/sandialabs/abox/internal/instance"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/pkg/cmd/completion"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"

	"github.com/spf13/cobra"
)

// Options holds the options for the stop command.
type Options struct {
	Factory *factory.Factory
	Force   bool
	Brief   bool     // Suppress final summary output
	Names   []string // Instance names to stop
}

// NewCmdStop creates a new stop command.
func NewCmdStop(f *factory.Factory, runF func(*Options) error) *cobra.Command {
	opts := &Options{
		Factory: f,
	}

	cmd := &cobra.Command{
		Use:   "stop <name...>",
		Short: "Stop one or more abox instances",
		Long:  "Gracefully stop one or more running instances. Shuts down the VM and stops all filter daemons.\n\nUse --force to skip the graceful shutdown timeout.",
		Example: `  abox stop dev                            # Graceful shutdown
  abox stop dev -f                         # Force stop immediately
  abox stop dev staging                    # Stop multiple instances`,
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: completion.Repeat(completion.StoppableInstances()),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Names = args
			if runF != nil {
				return runF(opts)
			}
			ctx := cmd.Context()
			return cmdutil.ForEach(args, func(name string) error {
				return runStop(ctx, opts, name)
			})
		},
	}

	cmd.Flags().BoolVarP(&opts.Force, "force", "f", false, "Force stop (don't wait for graceful shutdown)")

	return cmd
}

// Run executes the stop command with the given options and instance name.
func Run(ctx context.Context, opts *Options, name string) error {
	factory.Ensure(&opts.Factory)
	return runStop(ctx, opts, name)
}

func (o *Options) out() io.Writer { return o.Factory.IO.Out }

func runStop(ctx context.Context, opts *Options, name string) error {
	inst, paths, err := instance.LoadRequired(name)
	if err != nil {
		return err
	}

	factory.Ensure(&opts.Factory)
	w := opts.out()
	be, err := opts.Factory.BackendFor(name)
	if err != nil {
		return fmt.Errorf("failed to get backend: %w", err)
	}

	// Gate on EffectiveState, not just IsRunning: a paused VM (e.g. QEMU's
	// I/O-error pause when the host disk fills up) and an in-shutdown VM are
	// still active but IsRunning-false on libvirt — without the state check
	// stop would claim "not running" and leave the VM, daemons, and egress
	// rules in place.
	state := backend.EffectiveState(be.VM(), name)
	paused := state == backend.VMStatePaused
	crashed := state == backend.VMStateCrashed

	if !state.Active() && !crashed {
		// Filter/monitor daemons can outlive the VM (a failed start leaves them
		// behind after force-stopping it; out-of-band VM death doesn't reap them).
		// Reap only the daemons, never egress enforcement: if the backend's view
		// is wrong and the VM is actually running, dead filters fail closed (no
		// DNS, no proxy) whereas removed egress rules would fail open. Leftover
		// rules on a stopped VM are inert and replaced on the next start. Require
		// a positively shut-off state so an unreadable VM keeps its filters.
		if state == backend.VMStateStopped && leftoverDaemons(paths) {
			fmt.Fprintf(w, "Instance %q is not running; stopping leftover daemons.\n", name)
			stopDaemons(w, inst, name, true)
			logging.AuditInstance(name, logging.ActionInstanceStop, "leftover_daemons", true)
			return nil
		}
		fmt.Fprintf(w, "Instance %q is not running.\n", name)
		return nil
	}

	// Scope the privilege mode to this stop (see configureStopPrivilege) and
	// restore it on return so a shared Factory — restart runs stop then start —
	// can still prompt afterwards.
	restore := configureStopPrivilege(opts.Factory)
	defer restore()

	// Acquire the privileged helper now, before the (up to 60s) graceful
	// shutdown, so an interactive sudo/pkexec prompt for the egress teardown
	// appears at the start of the command rather than mid-way. Best-effort: on
	// failure the teardown below just reports the leftover rules.
	if err := opts.Factory.PreauthorizeEgress(name); err != nil {
		logging.Debug("could not pre-acquire privilege for egress teardown", "instance", name, "error", err)
	}

	if state.Active() {
		// Allow the vmnet-helper teardown (inside stopVM, on macOS ≤15) to prompt for a
		// password when attached to a terminal, so stop can kill the root-owned helper
		// without a passwordless-kill sudoers grant. No-op off macOS / on a non-TTY.
		opts.Factory.ConfigureInteractiveHelperSignaling()

		if err := stopVM(ctx, w, be, name, opts.Force, paused); err != nil {
			return err
		}
	} else {
		// Crashed: the VM process is already gone (e.g. vfkit died leaving a
		// stale PID file), but backend leftovers and the filter daemons/egress
		// rules may remain — exactly what stop exists to tear down. ForceStop
		// is best-effort cleanup here: virsh destroy clears a crashed libvirt
		// domain; on vfkit it removes the stale PID file and stops a leaked
		// vmnet-helper.
		fmt.Fprintf(w, "VM for instance %q is not running (crashed); cleaning up...\n", name)
		opts.Factory.ConfigureInteractiveHelperSignaling()
		if err := be.VM().ForceStop(ctx, name); err != nil {
			// Surface the failure but still tear down daemons/egress below —
			// partial cleanup beats none.
			fmt.Fprintf(w, "Warning: failed to clean up crashed VM leftovers: %v\n", err)
			logging.Warn("failed to clean up crashed VM", "instance", name, "error", err)
		}
	}

	cleanupAfterStop(ctx, w, opts, inst, name)

	if !opts.Brief {
		if crashed {
			fmt.Fprintf(w, "\nInstance %q cleaned up.\n", name)
		} else {
			fmt.Fprintf(w, "\nInstance %q stopped.\n", name)
		}
	}

	logging.AuditInstance(name, logging.ActionInstanceStop,
		"force", opts.Force,
	)

	return nil
}

// leftoverDaemons reports whether any of the instance's filter or monitor
// daemons is still alive. The monitor is checked even if monitoring has since
// been disabled in config, since a daemon started earlier may still run.
func leftoverDaemons(paths *config.Paths) bool {
	return slices.ContainsFunc([]string{paths.DNSPIDFile, paths.HTTPPIDFile, paths.MonitorPIDFile}, daemonAliveFn)
}

// daemonAliveFn is a seam so tests can simulate live daemons.
var daemonAliveFn = daemon.AliveByPIDFile

// stopVM stops the VM either forcefully or gracefully with a timeout fallback.
func stopVM(ctx context.Context, w io.Writer, be backend.Backend, name string, force, paused bool) error {
	if force {
		fmt.Fprintln(w, "Force stopping VM...")
		if err := be.VM().ForceStop(ctx, name); err != nil {
			return fmt.Errorf("failed to force stop VM: %w", err)
		}
		return nil
	}
	return gracefulStop(ctx, w, be, name, paused)
}

// stopPollInterval is the delay between graceful-shutdown state polls.
// Var-seam so tests can exercise the 60-iteration timeout without waiting.
var stopPollInterval = time.Second

// resumeForShutdown resumes a paused guest so it can process the ACPI shutdown
// event. Returns done=true when the stop is already complete (the VM could not
// be resumed and was force-stopped instead) and the caller should not proceed
// with the graceful path.
func resumeForShutdown(ctx context.Context, w io.Writer, be backend.Backend, name string) (done bool, err error) {
	fmt.Fprintf(w, "Instance %q is %s; resuming for graceful shutdown...\n", name, instance.PauseDetail(be.VM(), name))
	if err := be.VM().Resume(ctx, name); err != nil {
		// The caller's paused snapshot may be stale: if something resumed
		// the VM concurrently, Resume errors but the guest is healthy —
		// continue with the graceful path instead of hard-killing it.
		if be.VM().State(name) != backend.VMStatePaused {
			fmt.Fprintf(w, "Resume failed (%v) but the VM is no longer paused; continuing...\n", err)
			return false, nil
		}
		// Still paused (e.g. the host disk is still full): graceful shutdown
		// is impossible and force-stop is the only way down.
		fmt.Fprintf(w, "Could not resume (%v); force stopping...\n", err)
		if err := be.VM().ForceStop(ctx, name); err != nil {
			return true, fmt.Errorf("failed to force stop VM: %w", err)
		}
		return true, nil
	}
	return false, nil
}

// gracefulStop attempts a graceful shutdown with a 60-second timeout, then force-stops.
func gracefulStop(ctx context.Context, w io.Writer, be backend.Backend, name string, paused bool) error {
	if paused {
		if done, err := resumeForShutdown(ctx, w, be, name); done {
			return err
		}
	}

	fmt.Fprint(w, "Stopping VM (graceful shutdown)")
	if err := be.VM().Stop(ctx, name); err != nil {
		// The guest may have halted in the window since the caller's state
		// snapshot — e.g. it died right after being resumed because the pending
		// I/O error proved fatal. Shutdown already happened; proceed to the
		// daemon/egress cleanup instead of failing the stop.
		if be.VM().State(name).Halted() {
			fmt.Fprintln(w)
			fmt.Fprintln(w, "VM already exited.")
			return nil
		}
		return fmt.Errorf("failed to stop VM: %w", err)
	}

	// Poll Halted() rather than !IsRunning: a guest that re-pauses mid-shutdown
	// (disk filled up again) is neither running nor halted, and must fall
	// through to the force-stop below instead of being reported as stopped.
	for range 60 {
		select {
		case <-ctx.Done():
			fmt.Fprintln(w)
			return ctx.Err()
		case <-time.After(stopPollInterval):
		}
		fmt.Fprint(w, ".")
		if be.VM().State(name).Halted() {
			break
		}
	}
	fmt.Fprintln(w)

	if !be.VM().State(name).Halted() {
		fmt.Fprintln(w, "Graceful shutdown timed out, forcing stop...")
		if err := be.VM().ForceStop(ctx, name); err != nil {
			return fmt.Errorf("failed to force stop VM: %w", err)
		}
	}
	return nil
}

// cleanupAfterStop stops the filter/monitor daemons and tears down egress
// enforcement. Daemons go first: the VM is already down, so stopping the
// filters cannot fail open, and it guarantees they are reaped even if the
// privileged egress teardown is slow or interrupted (e.g. Ctrl-C at a prompt).
func cleanupAfterStop(ctx context.Context, w io.Writer, opts *Options, inst *config.Instance, name string) {
	stopDaemons(w, inst, name, false)

	// Tear down egress enforcement (Linux: iptables DNS redirect + nwfilter;
	// macOS: the per-instance pf anchor) via the egress seam. Whether this may
	// prompt for a password was decided by configureStopPrivilege in runStop
	// (TTY-gated; non-TTY runs are best-effort). Any unprivileged resource
	// (e.g. the nwfilter) is removed regardless.
	if opts.Factory != nil {
		if be, err := opts.Factory.BackendFor(name); err == nil && be != nil {
			if ec := be.EgressController(); ec != nil {
				fmt.Fprintln(w, "Removing egress rules...")
				if err := ec.Remove(ctx, inst); err != nil {
					logging.Warn("failed to remove egress rules", "error", err, "instance", name)
				}
			}
		}
	}
}

// stopDaemons stops the instance's monitor (when enabled, or always if
// forceMonitor), HTTP filter, and DNS filter daemons. Each stop is a no-op when
// its daemon isn't running.
func stopDaemons(w io.Writer, inst *config.Instance, name string, forceMonitor bool) {
	if inst.Monitor.Enabled || forceMonitor {
		fmt.Fprintln(w, "Stopping monitor daemon...")
		stopMonitorFn(name)
	}

	fmt.Fprintln(w, "Stopping HTTP filter...")
	stopHTTPFn(name)

	fmt.Fprintln(w, "Stopping DNS filter...")
	stopDNSFn(name)
}

// Daemon stop seams so tests can observe which daemons were stopped.
var (
	stopMonitorFn = daemon.StopMonitorDaemon
	stopHTTPFn    = daemon.StopHTTPFilter
	stopDNSFn     = daemon.StopDNSFilter
)
