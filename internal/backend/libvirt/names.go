//go:build linux

package libvirt

import (
	"os"

	"github.com/sandialabs/abox/internal/config"
)

// domainName returns the per-user libvirt domain name for an instance. The
// libvirt domain namespace (qemu:///system) is shared by every user of the host,
// so the uid is part of the name. Instances created before v0.11 used the
// name-only abox-<name>; they are refused before reaching the backend (see
// instance.RequireCurrent), and the salvage path reaches their domain only
// through ownedLegacyDomain.
func domainName(instanceName string) string {
	return config.DomainNameFor(os.Getuid(), instanceName)
}

// filterName returns the per-user libvirt nwfilter name for an instance.
func filterName(instanceName string) string {
	return config.FilterNameFor(os.Getuid(), instanceName)
}
