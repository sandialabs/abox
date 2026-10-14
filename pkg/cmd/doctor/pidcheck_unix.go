//go:build unix

package doctor

import (
	"github.com/sandialabs/abox/internal/childproc"
	"github.com/sandialabs/abox/internal/daemon"
)

// filterPIDAlive reports whether the filter daemon's PID file references a live
// abox process. supported is always true on unix.
func filterPIDAlive(procName, pidFile string) (alive, supported bool) {
	sup := childproc.Supervisor{Name: procName, Matches: daemon.IsAboxProcess}
	return sup.IsRunning(pidFile), true
}
