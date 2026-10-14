//go:build !unix

package doctor

// filterPIDAlive reports supported=false: there is no PID-liveness probe on
// this platform, so the filter consistency check skips its PID cross-check.
func filterPIDAlive(_, _ string) (alive, supported bool) {
	return false, false
}
