//go:build darwin

package shared

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// candidatePIDs lists running ssh processes via `pgrep -x ssh` (macOS has no
// /proc). The SSH tunnel is started with `ssh -f` (self-backgrounding), so its
// PID is not the child abox launched — processIsTunnel then recovers it by its
// exact -L/-R forward argument plus the instance's user@ip target.
func candidatePIDs() ([]int, error) {
	out, err := exec.Command("pgrep", "-x", "ssh").Output()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		// pgrep exits 1 with no output when there are no matches: that is an
		// empty candidate list, so WaitForTunnel keeps polling.
		if trimmed == "" {
			return nil, nil
		}
		return nil, fmt.Errorf("pgrep failed: %w", err)
	}

	var pids []int
	for line := range strings.FieldsSeq(trimmed) {
		if pid, perr := strconv.Atoi(line); perr == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// processInfo returns pid's owner uid and argv via ps. -ww disables width
// truncation, which would otherwise cut the trailing user@ip target off long
// ssh command lines. ps reports the command as one string, so argv is
// recovered by splitting on whitespace; abox's own ssh arguments contain no
// spaces, so this is exact for the tunnels we look for.
func processInfo(pid int) ([]string, int, error) {
	out, err := exec.Command("ps", "-ww", "-p", strconv.Itoa(pid), "-o", "uid=,command=").Output()
	if err != nil {
		return nil, 0, err
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		return nil, 0, errors.New("unexpected ps output")
	}
	uid, err := strconv.Atoi(fields[0])
	if err != nil {
		return nil, 0, fmt.Errorf("unexpected ps uid %q: %w", fields[0], err)
	}
	return fields[1:], uid, nil
}
