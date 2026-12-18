//go:build e2e

package e2e

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestTimesync verifies cloud-init installs the abox-timesync timer and that
// the guest exposes the RTC it depends on — the premise behind recovering the
// clock after host sleep. See docs/troubleshooting.md.
func TestTimesync(t *testing.T) {
	skipIfBackendUnavailable(t)
	skipIfNoConfiguredBaseImage(t)
	skipInShortMode(t)

	env := newTestEnv(t)
	inst := env.newTestInstance()
	inst.create()
	inst.start()

	if !inst.waitForRunning(60 * time.Second) {
		t.Fatal("Instance did not start")
	}
	if !inst.waitForSSH(120 * time.Second) {
		t.Fatal("SSH did not become available")
	}
	// The timer is enabled by runcmd, so wait for cloud-init to finish.
	inst.waitForCloudInit()

	// The fix's premise: the guest exposes an RTC that follows host time
	// (rtc_cmos on x86, rtc-pl031 on ARM Virtualization.framework guests).
	if result := inst.ssh("test", "-r", "/sys/class/rtc/rtc0/since_epoch"); !result.Success() {
		t.Fatal("guest has no readable /sys/class/rtc/rtc0/since_epoch; abox-timesync cannot work on this backend/image")
	}

	result := inst.ssh("systemctl", "is-active", "abox-timesync.timer")
	if !result.Success() {
		t.Fatalf("abox-timesync.timer not active: %s%s", result.Stdout, result.Stderr)
	}

	t.Run("resync-after-drift", func(t *testing.T) {
		inst := inst.sub(t)
		// Force the clock far into the past, then trigger one sync.
		if result := inst.ssh("sudo", "date", "-u", "-s", "@1000000000"); !result.Success() {
			t.Fatalf("failed to set guest clock: %s%s", result.Stdout, result.Stderr)
		}
		if result := inst.ssh("sudo", "systemctl", "start", "abox-timesync.service"); !result.Success() {
			t.Fatalf("failed to run abox-timesync.service: %s%s", result.Stdout, result.Stderr)
		}

		// One string: ssh joins argv and the remote login shell re-parses it, so a
		// split `sh -c ...` would run a bare `echo` (see guestHasCommand).
		result := inst.ssh("echo $(date -u +%s) $(cat /sys/class/rtc/rtc0/since_epoch)")
		fields := strings.Fields(result.Stdout)
		if len(fields) != 2 {
			t.Fatalf("unexpected clock output: %s%s", result.Stdout, result.Stderr)
		}
		sys, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			t.Fatalf("bad system clock value %q: %v", fields[0], err)
		}
		rtc, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("bad RTC value %q: %v", fields[1], err)
		}
		// The script's threshold is 2s; allow slack for the two reads.
		if diff := sys - rtc; diff < -5 || diff > 5 {
			t.Errorf("guest clock not resynced from RTC: system=%d rtc=%d (diff %ds)", sys, rtc, diff)
		}
	})
}
