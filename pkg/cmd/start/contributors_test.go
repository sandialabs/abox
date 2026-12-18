package start

import (
	"testing"

	"github.com/sandialabs/abox/internal/cloudinit"
	"github.com/sandialabs/abox/internal/config"
)

// The XFS root writeback must be the first runcmd entry (anything ahead of it
// widens the window in which a hard stop leaves RHEL 8/9 guests unbootable),
// and the final sync the last (so every first-boot write is durable).
func TestCloudInitContributorsOrder(t *testing.T) {
	inst := &config.Instance{Gateway: "10.10.12.1"}
	got := cloudInitContributors(inst, "", &cloudinit.TimesyncContributor{})
	if len(got) == 0 {
		t.Fatal("no contributors")
	}
	if _, ok := got[0].(*cloudinit.RootFSWritebackContributor); !ok {
		t.Errorf("first contributor is %T, want *cloudinit.RootFSWritebackContributor", got[0])
	}
	if _, ok := got[len(got)-1].(*cloudinit.FinalSyncContributor); !ok {
		t.Errorf("last contributor is %T, want *cloudinit.FinalSyncContributor", got[len(got)-1])
	}
	var hasRepair bool
	for _, c := range got {
		if _, ok := c.(*cloudinit.SSHHostKeyRepairContributor); ok {
			hasRepair = true
		}
	}
	if !hasRepair {
		t.Error("SSH host key repair contributor missing")
	}
}
