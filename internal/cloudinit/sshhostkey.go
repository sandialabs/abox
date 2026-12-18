package cloudinit

import (
	_ "embed"
	"strings"
)

//go:embed templates/ssh-hostkey-repair.sh
var sshHostKeyRepairScript string

// SSHHostKeyRepairContributor adds a bootcmd that, on every boot, replaces SSH
// host keys a hard power-off left empty, before sshd needs them. Keys stay
// guest-generated and stable across starts; this only repairs a pair that was
// lost, so a repaired guest presents a new host key (see
// docs/troubleshooting.md for the known_hosts step that then needs).
// Unconditional on all backends: every guest runs sshd from cloud-init keys.
type SSHHostKeyRepairContributor struct{}

// Contribute returns the bootcmd entry for the host key repair.
func (c *SSHHostKeyRepairContributor) Contribute() (*Contribution, error) {
	return &Contribution{Bootcmd: []string{shellBlockItem(sshHostKeyRepairScript)}}, nil
}

// shellBlockItem renders a shell script as one bootcmd/runcmd list item: a YAML
// literal block ("  - |") with each line indented under it.
func shellBlockItem(script string) string {
	var b strings.Builder
	b.WriteString("  - |\n")
	for line := range strings.SplitSeq(strings.TrimRight(script, "\n"), "\n") {
		if line != "" {
			b.WriteString("    " + line)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
