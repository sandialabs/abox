package cloudinit

import (
	_ "embed"
	"strings"
)

//go:embed templates/abox-timesync.sh
var timesyncScript string

//go:embed templates/abox-timesync.service
var timesyncService string

//go:embed templates/abox-timesync.timer
var timesyncTimer string

//go:embed templates/write-file-timesync-script.yaml.tmpl
var writeFileTimesyncScriptTmpl string

//go:embed templates/write-file-timesync-service.yaml.tmpl
var writeFileTimesyncServiceTmpl string

//go:embed templates/write-file-timesync-timer.yaml.tmpl
var writeFileTimesyncTimerTmpl string

// TimesyncContributor installs a systemd timer that resteps the guest clock
// from the RTC when they diverge. Host sleep pauses the VM and stalls the
// guest system clock while the emulated RTC keeps following host time, and
// the guest has no NTP path (default-deny egress). Unconditional on all
// backends: harmless where kvmclock already keeps time (libvirt), required
// on vfkit (macOS Virtualization.framework).
type TimesyncContributor struct{}

// Contribute returns write_files and runcmd content for the timesync unit.
func (c *TimesyncContributor) Contribute() (*Contribution, error) {
	var writeFiles []string
	for _, entry := range []struct{ name, tmpl, content string }{
		{"write-file-timesync-script", writeFileTimesyncScriptTmpl, timesyncScript},
		{"write-file-timesync-service", writeFileTimesyncServiceTmpl, timesyncService},
		{"write-file-timesync-timer", writeFileTimesyncTimerTmpl, timesyncTimer},
	} {
		rendered, err := RenderTemplate(entry.name, entry.tmpl, writeFileData{
			Content: IndentLines(entry.content),
		})
		if err != nil {
			return nil, err
		}
		writeFiles = append(writeFiles, strings.TrimRight(rendered, "\n"))
	}

	// The explicit oneshot start performs one synchronous sync during
	// cloud-init, so later runcmd steps (CA trust update, Tetragon install)
	// already run with a correct clock.
	runcmd := []string{
		"  - systemctl daemon-reload",
		"  - systemctl enable --now abox-timesync.timer",
		"  - systemctl start abox-timesync.service",
	}

	return &Contribution{
		WriteFiles: writeFiles,
		Runcmd:     runcmd,
	}, nil
}
