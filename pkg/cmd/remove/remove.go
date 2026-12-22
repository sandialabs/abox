package remove

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/daemon"
	"github.com/sandialabs/abox/internal/instance"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/validation"
	"github.com/sandialabs/abox/pkg/cmd/completion"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmd/forward/shared"
	"github.com/sandialabs/abox/pkg/cmdutil"

	"github.com/spf13/cobra"
)

// Options holds the options for the remove command.
type Options struct {
	Factory        *factory.Factory
	Force          bool
	SkipDaemonStop bool     // Skip stopping daemons (already stopped by caller)
	Brief          bool     // Suppress final summary output
	Names          []string // Instance names to remove
}

// NewCmdRemove creates a new remove command.
func NewCmdRemove(f *factory.Factory, runF func(*Options) error) *cobra.Command {
	opts := &Options{
		Factory: f,
	}

	cmd := &cobra.Command{
		Use:   "remove <name...>",
		Short: "Remove one or more abox instances",
		Long: `Remove instances and all their resources.

This will:
  - Stop and delete the VM
  - Delete the network
  - Delete all instance data (disk, config, keys)`,
		Example: `  abox remove dev                          # Remove with confirmation
  abox remove dev -f                       # Skip confirmation
  abox remove dev staging                  # Remove multiple instances`,
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: completion.Repeat(completion.AllInstances()),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Names = args
			if !opts.Force && len(args) > 1 {
				if !opts.Factory.IO.IsTerminal() {
					return &cmdutil.ErrHint{
						Err:  errors.New("confirmation required"),
						Hint: "Use --force to skip",
					}
				}
				w := opts.out()
				fmt.Fprintf(w, "This will permanently delete %d instances and all their data:\n", len(args))
				fmt.Fprintf(w, "  %s\n", strings.Join(args, ", "))
				if !opts.Factory.Prompter.Confirm("Are you sure? [y/N] ") {
					return &cmdutil.ErrCancel{}
				}
				opts.Force = true
			}

			if runF != nil {
				return runF(opts)
			}

			ctx := cmd.Context()
			return cmdutil.ForEach(args, func(name string) error {
				return runRemove(ctx, opts, name)
			})
		},
	}

	cmd.Flags().BoolVarP(&opts.Force, "force", "f", false, "Skip confirmation prompt")

	return cmd
}

// Run executes the remove command with the given options and instance name.
func Run(ctx context.Context, opts *Options, name string) error {
	factory.Ensure(&opts.Factory)
	return runRemove(ctx, opts, name)
}

func (o *Options) out() io.Writer { return o.Factory.IO.Out }

func runRemove(ctx context.Context, opts *Options, name string) error {
	inst, paths, err := instance.LoadAny(name)
	if err != nil {
		return err
	}

	// Legacy root-owned storage can't be deleted unprivileged; require migration
	// first (then the disk lives in user-owned storage and removes cleanly) rather
	// than silently orphaning the root-owned disk.
	if err := instance.RequireMigrated(inst, paths); err != nil {
		return err
	}

	// Get the backend for this instance
	factory.Ensure(&opts.Factory)
	w := opts.out()
	be, err := opts.Factory.BackendFor(name)
	if err != nil {
		return fmt.Errorf("failed to get backend: %w", err)
	}

	// A pre-v0.11 VM lives under the old shared domain name, which v0.11's stop
	// no longer manages: refuse (with the virsh shutdown command) rather than
	// deleting the disk out from under a running QEMU.
	// A directory copied from another user records THEIR disk, so a domain using
	// that disk is theirs too: it is neither checked nor touched, whatever the
	// instance's bridge naming says. Only the copy is removed.
	foreignDisk := config.DiskInOtherUsersStorage(inst, paths)
	if inst.IsPreV011() && !foreignDisk {
		checker, ok := be.(backend.LegacyHaltChecker)
		if !ok {
			return fmt.Errorf("backend %q cannot verify that pre-v0.11 instance %q is stopped", be.Name(), name)
		}
		if err := checker.EnsureLegacyHalted(inst, paths); err != nil {
			return err
		}
	}

	// Confirm — In the doDown TUI path, Force is always true so this is never reached.
	if !opts.Force {
		if err := confirmRemove(opts, w, name); err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "Removing instance %q...\n", name)

	// Serialize resource teardown against a concurrent create. Freeing the
	// per-instance allocations (subnet/port, and for VMware the vmnet plus the
	// shared /etc/vmware/networking edit performed in Network().Delete) races an
	// allocating create otherwise; this mirrors the lock create holds around
	// allocation. Acquired after the confirm prompt so it never blocks on input.
	if err := config.AcquireLock(); err != nil {
		return fmt.Errorf("failed to acquire lock: %w", err)
	}
	defer func() { _ = config.ReleaseLock() }()

	// Allow the vmnet-helper teardown (in cleanupBackendResources, on macOS ≤15) to
	// prompt for a password when attached to a terminal, so remove can kill the
	// root-owned helper. No-op off macOS / on a non-TTY.
	opts.Factory.ConfigureInteractiveHelperSignaling()

	stopServices(w, opts, name, inst, paths)
	switch {
	case foreignDisk:
		fmt.Fprintf(w, "  Skipping host resources: the disk %s belongs to another user\n", paths.DiskDir)
	case inst.IsPreV011():
		// Fatal, unlike the best-effort teardown below: a domain that could not
		// be undefined (e.g. started since the earlier halt check) still uses
		// the disk this command is about to delete.
		if err := cleanupLegacyResources(w, be, inst, paths); err != nil {
			return err
		}
	case inst.HasForeignNames():
		// The recorded names derive from another uid: whatever exists under them
		// is not ours to delete. Remove only this user's instance data.
		fmt.Fprintf(w, "  Skipping host resources: bridge %s does not belong to the current user\n", inst.Bridge)
	default:
		cleanupBackendResources(ctx, w, opts, be, inst, name)
	}

	// Delete instance data (user config directory)
	fmt.Fprintln(w, "  Deleting instance data...")
	if err := config.Delete(name); err != nil {
		return fmt.Errorf("failed to delete instance data: %w", err)
	}

	deleteDiskDirectory(w, inst, name, paths)
	removeSocketFiles(paths)

	if !opts.Brief {
		fmt.Fprintf(w, "\nInstance %q removed.\n", name)
	}
	if inst.IsPreV011() && !foreignDisk {
		fmt.Fprint(w, legacyCleanupCommands(inst))
	}

	// Audit to syslog only - instance data already deleted
	logging.AuditInstance(name, logging.ActionInstanceRemove)

	return nil
}

// confirmRemove prompts the user for confirmation before removing an instance.
func confirmRemove(opts *Options, w io.Writer, name string) error {
	if !opts.Factory.IO.IsTerminal() {
		return &cmdutil.ErrHint{
			Err:  errors.New("confirmation required"),
			Hint: "Use --force to skip",
		}
	}
	fmt.Fprintf(w, "This will permanently delete instance %q and all its data.\n", name)
	if !opts.Factory.Prompter.Confirm("Are you sure? [y/N] ") {
		return &cmdutil.ErrCancel{}
	}
	return nil
}

// stopServices stops port forwards and daemons for the instance.
func stopServices(w io.Writer, opts *Options, name string, inst *config.Instance, paths *config.Paths) {
	// Clean up port forwards
	fmt.Fprintln(w, "  Stopping port forwards...")
	if err := shared.CleanupForwards(inst.GetUser(), inst.IPAddress, paths.Instance); err != nil {
		logging.Warn("failed to clean up forwards", "error", err, "instance", name)
	}

	// Stop daemons if not already stopped
	if !opts.SkipDaemonStop {
		fmt.Fprintln(w, "  Stopping monitor daemon...")
		daemon.StopMonitorDaemon(name)

		fmt.Fprintln(w, "  Stopping DNS filter...")
		daemon.StopDNSFilter(name)

		fmt.Fprintln(w, "  Stopping HTTP filter...")
		daemon.StopHTTPFilter(name)
	}
}

// cleanupBackendResources tears down the VM, egress enforcement, and network.
func cleanupBackendResources(ctx context.Context, w io.Writer, _ *Options, be backend.Backend, inst *config.Instance, name string) {
	// Delete the VM first so the nwfilter is unbound before egress teardown
	// undefines it (libvirt refuses to undefine a bound nwfilter).
	if be.VM().Exists(name) {
		fmt.Fprintln(w, "  Deleting VM...")
		if err := be.VM().Remove(ctx, name); err != nil {
			logging.Warn("failed to delete domain", "error", err, "instance", name)
		}
	} else {
		// Surface the skip: if the name resolved wrong (e.g. the config read
		// inside the resolver failed and it fell back to the per-user scheme for
		// a legacy instance), the domain leaks and this line is the user's cue.
		fmt.Fprintln(w, "  VM not found, skipping...")
	}

	// Tear down egress enforcement (nwfilter + host iptables rules). Remove is
	// idempotent, so it runs unconditionally even for never-started instances.
	if ec := be.EgressController(); ec != nil {
		fmt.Fprintln(w, "  Removing egress rules...")
		if err := ec.Remove(ctx, inst); err != nil {
			logging.Warn("failed to remove egress rules", "error", err, "instance", name)
		}
	}

	// Delete network
	if be.Network().Exists(inst.Bridge) {
		fmt.Fprintln(w, "  Deleting network...")
		if err := be.Network().Delete(ctx, inst.Bridge); err != nil {
			logging.Warn("failed to delete network", "error", err, "instance", name)
		}
	}
}

// cleanupLegacyResources tears down what can be proven to belong to a pre-v0.11
// instance. Its domain is undefined only when the backend proves it uses this
// instance's disk. Its network, nwfilter, and host firewall rules live under
// names derived from the instance name alone — another user's same-named
// instance would share them — and nothing about them proves ownership, so they
// are never touched here; legacyCleanupCommands prints the manual cleanup.
func cleanupLegacyResources(w io.Writer, be backend.Backend, inst *config.Instance, paths *config.Paths) error {
	remover, ok := be.(backend.LegacyDomainRemover)
	if !ok {
		return fmt.Errorf("backend %q cannot remove pre-v0.11 instance %q's VM", be.Name(), inst.Name)
	}
	removed, err := remover.RemoveLegacyDomain(inst, paths)
	if err != nil {
		return fmt.Errorf("failed to delete VM %s; instance data was kept: %w", config.LegacyDomainName(inst.Name), err)
	}
	if removed {
		fmt.Fprintf(w, "  Deleted VM %s\n", config.LegacyDomainName(inst.Name))
	} else {
		fmt.Fprintln(w, "  VM not found (or not this instance's), skipping...")
	}
	return nil
}

// legacyCleanupCommands returns the manual commands that remove a pre-v0.11
// instance's leftover host objects. They are inert once the instance is gone —
// v0.11 never creates bridges under the old names and allocation skips defined
// subnets — so cleanup is optional housekeeping. The firewall chain names mirror
// the privilege helper's derivation (internal/privilege, chainSpec.name): the
// prefix plus the first 8 bytes of sha256(bridge) in hex.
func legacyCleanupCommands(inst *config.Instance) string {
	br := inst.Bridge
	sum := sha256.Sum256([]byte(br))
	h := hex.EncodeToString(sum[:8])
	var b strings.Builder
	fmt.Fprintf(&b, "\nIts network, nwfilter, and firewall rules use shared names, so they were left\n")
	fmt.Fprintf(&b, "in place. If no other user has an instance named %q, remove them with:\n", inst.Name)
	fmt.Fprintf(&b, "  virsh -c qemu:///system net-destroy %s\n", br)
	fmt.Fprintf(&b, "  virsh -c qemu:///system net-undefine %s\n", br)
	fmt.Fprintf(&b, "  virsh -c qemu:///system nwfilter-undefine %s\n", config.LegacyFilterName(inst.Name))
	for _, ipt := range []string{"iptables", "ip6tables"} {
		for _, c := range []struct{ parent, chain string }{{"INPUT", "ABOX-" + h}, {"FORWARD", "ABOXF-" + h}} {
			fmt.Fprintf(&b, "  sudo %s -w -D %s -i %s -j %s\n", ipt, c.parent, br, c.chain)
			fmt.Fprintf(&b, "  sudo %s -w -F %s && sudo %s -w -X %s\n", ipt, c.chain, ipt, c.chain)
		}
	}
	fmt.Fprintf(&b, "  sudo iptables -t nat -S PREROUTING | grep -- '-i %s '   # delete each match with -D\n", br)
	return b.String()
}

// deleteDiskDirectory removes the disk directory in the backend storage location.
// Disk storage is user-owned, so this runs unprivileged.
//
// A copied instance directory (HasForeignNames) also records the other user's
// disk location. That disk is theirs and is left alone.
func deleteDiskDirectory(w io.Writer, inst *config.Instance, name string, paths *config.Paths) {
	if paths.DiskDir == "" {
		return
	}
	if config.DiskInOtherUsersStorage(inst, paths) ||
		(inst.HasForeignNames() && !validation.PathWithin(paths.DiskDir, config.LibvirtStorageDir())) {
		fmt.Fprintf(w, "  Skipping disk: %s is outside your storage\n", paths.DiskDir)
		return
	}
	if err := instance.RemoveDiskDir(paths); err != nil {
		logging.Warn("failed to delete disk directory", "error", err, "instance", name, "path", paths.DiskDir)
	}
}

// removeSocketFiles removes leftover runtime files (sockets and PID files) that
// live in the runtime dir, not the instance dir that config.Delete removes.
// This is belt-and-suspenders: stopServices already reaps these via the daemon
// Stop* helpers (cleanupDaemonFiles). It covers all runtime files — DNS, HTTP,
// and monitor sockets plus their PID files — so it stays self-consistent rather
// than cleaning an arbitrary subset.
func removeSocketFiles(paths *config.Paths) {
	runtimeFiles := map[string]string{
		"DNS socket":         paths.DNSSocket,
		"DNS PID file":       paths.DNSPIDFile,
		"HTTP socket":        paths.HTTPSocket,
		"HTTP PID file":      paths.HTTPPIDFile,
		"monitor RPC socket": paths.MonitorRPCSocket,
		"monitor PID file":   paths.MonitorPIDFile,
	}
	for label, path := range runtimeFiles {
		if path == "" {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			logging.Warn("failed to remove "+label, "path", path, "error", err)
		}
	}
}
