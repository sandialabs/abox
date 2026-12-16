//go:build linux

package libvirt

import (
	"fmt"
	"slices"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/virsh"
)

var (
	_ backend.LegacyHaltChecker   = (*Backend)(nil)
	_ backend.LegacyDomainRemover = (*Backend)(nil)
)

// EnsureLegacyHalted implements backend.LegacyHaltChecker for pre-v0.11
// instances, whose domain lives under the old name-only name (abox-<name>).
// That name is shared by every user of the host, so the domain is only
// examined when ownedLegacyDomain proves it uses this instance's disk: an absent
// domain, or another user's same-named one, cannot be holding our disk open.
// An owned domain must be positively halted; anything else (running, paused,
// in shutdown, unknown) is refused with the virsh command to shut it down,
// since v0.11's `abox stop` no longer manages old-named domains.
func (b *Backend) EnsureLegacyHalted(inst *config.Instance, paths *config.Paths) error {
	domain := config.LegacyDomainName(inst.Name)
	exists, owned, err := ownedLegacyDomain(inst, paths, domain)
	if err != nil {
		return err
	}
	if !exists || !owned {
		return nil
	}
	return requireLegacyHalted(inst, domain)
}

// requireLegacyHalted refuses unless the (already ownership-verified) old-named
// domain is positively halted.
func requireLegacyHalted(inst *config.Instance, domain string) error {
	state := virsh.DomainState(domain)
	if parseDomainState(state).Halted() {
		return nil
	}
	return &errhint.ErrHint{
		Err:  fmt.Errorf("instance %q's VM (%s) is not stopped (state: %s)", inst.Name, domain, state),
		Hint: fmt.Sprintf("Shut it down first: `virsh -c qemu:///system shutdown %s`", domain),
	}
}

// RemoveLegacyDomain implements backend.LegacyDomainRemover. Only a domain that
// ownedLegacyDomain proves uses this instance's disk is undefined; another user's
// same-named domain is left alone. Storage is kept (remove deletes the disk
// directory itself), and snapshot metadata is discarded with the domain since
// the disk that holds the snapshots is about to be deleted. The halt state is
// re-checked here, immediately before the undefine, rather than trusted from an
// earlier EnsureLegacyHalted: the domain could have been started in between
// (remove prompts for confirmation and waits for the data-dir lock).
func (b *Backend) RemoveLegacyDomain(inst *config.Instance, paths *config.Paths) (bool, error) {
	domain := config.LegacyDomainName(inst.Name)
	exists, owned, err := ownedLegacyDomain(inst, paths, domain)
	if err != nil || !exists || !owned {
		return false, err
	}
	if err := requireLegacyHalted(inst, domain); err != nil {
		return false, err
	}
	if err := virsh.UndefineDomainDiscardingSnapshots(domain); err != nil {
		return false, err
	}
	return true, nil
}

// ownedLegacyDomain reports whether the old-named domain exists and is this
// instance's: one of its disks is paths.Disk. Old names derive from the instance
// name alone, so on a shared host the domain may be ANOTHER USER'S; this is the
// single ownership gate for every action on it (EnsureLegacyHalted,
// RemoveLegacyDomain). Both probes fail CLOSED: a transient listing or dumpxml
// error must not read as "absent" or "foreign".
func ownedLegacyDomain(inst *config.Instance, paths *config.Paths, domain string) (exists, owned bool, err error) {
	exists, err = virsh.DomainDefined(domain)
	if err != nil {
		return false, false, fmt.Errorf("cannot verify legacy-named domain %s exists for %q: %w", domain, inst.Name, err)
	}
	if !exists {
		return false, false, nil
	}
	disks, err := virsh.DomainDiskPaths(domain)
	if err != nil {
		return true, false, fmt.Errorf("cannot verify ownership of legacy-named domain %s for %q: %w", domain, inst.Name, err)
	}
	if !slices.Contains(disks, paths.Disk) {
		logging.Warn("legacy-named domain does not use this instance's disk (likely another user's same-named instance); leaving it alone",
			"instance", inst.Name, "domain", domain, "disk", paths.Disk)
		return true, false, nil
	}
	return true, true, nil
}
