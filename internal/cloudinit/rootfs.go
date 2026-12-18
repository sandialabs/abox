package cloudinit

import _ "embed"

//go:embed templates/rootfs-writeback.sh
var rootFSWritebackScript string

// RootFSWritebackContributor adds a runcmd that freezes and thaws an XFS root
// so the superblock cloud-init's first-boot grow left only in the journal is
// written back. Without it, a hard stop before XFS writes it back on its own
// leaves RHEL 8/9 guests unable to mount root. It must be the FIRST runcmd
// entry to keep the window short; the window from cloud-init's resizefs (init
// stage) to runcmd (final stage) remains. No-op on non-XFS roots.
type RootFSWritebackContributor struct{}

// Contribute returns the runcmd entry for the root filesystem writeback.
func (c *RootFSWritebackContributor) Contribute() (*Contribution, error) {
	return &Contribution{Runcmd: []string{shellBlockItem(rootFSWritebackScript)}}, nil
}

// FinalSyncContributor adds a runcmd that syncs everything first boot wrote.
// It must be the LAST runcmd entry: later contributors rewrite files that
// later boots depend on (update-ca-trust regenerates the system CA bundle that
// cloud-init itself loads at import), and a hard stop before those reach disk
// left an empty bundle that crashed every cloud-init stage on the next boot.
// With it, "cloud-init status: done" means first boot's writes are durable.
type FinalSyncContributor struct{}

// Contribute returns the final sync runcmd entry.
func (c *FinalSyncContributor) Contribute() (*Contribution, error) {
	return &Contribution{Runcmd: []string{"  - sync"}}, nil
}
