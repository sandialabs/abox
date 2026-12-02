//go:build linux

package shared

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// candidatePIDs lists every PID in /proc. No /proc/[pid]/exe check: tunnels are
// ssh processes (not abox), and processIsTunnel filters candidates by owner and
// exact argv.
func candidatePIDs() ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to read /proc: %w", err)
	}

	pids := make([]int, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue // Not a PID directory
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

// processInfo returns pid's argv (from the NUL-separated /proc/[pid]/cmdline,
// so elements are exact) and the uid owning /proc/[pid].
func processInfo(pid int) ([]string, int, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, 0, errors.New("unexpected stat type for " + dir)
	}

	data, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return nil, 0, err // Process may have exited
	}
	argv := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
	return argv, int(st.Uid), nil
}
