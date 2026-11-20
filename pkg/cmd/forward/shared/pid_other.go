//go:build !linux && !darwin

package shared

import (
	"fmt"
	"runtime"
)

// candidatePIDs is unsupported on platforms with neither /proc nor pgrep
// (currently Windows). Port forwarding has no VM backend to target there yet,
// so this returns a clear error rather than a silent no-match.
func candidatePIDs() ([]int, error) {
	return nil, fmt.Errorf("finding processes by command line is not supported on %s", runtime.GOOS)
}

// processInfo is unsupported here; see candidatePIDs.
func processInfo(int) ([]string, int, error) {
	return nil, 0, fmt.Errorf("reading process command lines is not supported on %s", runtime.GOOS)
}
