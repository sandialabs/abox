package shared

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/procutil"
	"github.com/sandialabs/abox/internal/sshutil"
)

// ForwardEntry represents a single port forward record.
type ForwardEntry struct {
	HostPort  int       `json:"host_port"`
	GuestPort int       `json:"guest_port"`
	PID       int       `json:"pid"`
	CreatedAt time.Time `json:"created_at"`
	Reverse   bool      `json:"reverse,omitempty"`
}

// ForwardsFile represents the forwards.json structure.
type ForwardsFile struct {
	Forwards []ForwardEntry `json:"forwards"`
}

// GetForwardsFilePath returns the path to forwards.json for an instance.
func GetForwardsFilePath(instanceDir string) string {
	return filepath.Join(instanceDir, "forwards.json")
}

// LoadForwards loads the forwards file for an instance.
func LoadForwards(instanceDir string) (*ForwardsFile, error) {
	path := GetForwardsFilePath(instanceDir)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &ForwardsFile{Forwards: []ForwardEntry{}}, nil
	}
	if err != nil {
		return nil, err
	}

	var forwards ForwardsFile
	if err := json.Unmarshal(data, &forwards); err != nil {
		return nil, err
	}
	return &forwards, nil
}

// SaveForwards saves the forwards file for an instance.
func SaveForwards(instanceDir string, forwards *ForwardsFile) error {
	path := GetForwardsFilePath(instanceDir)
	data, err := json.MarshalIndent(forwards, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// AddForward adds a forward to the forwards file.
func AddForward(instanceDir string, entry ForwardEntry) error {
	forwards, err := LoadForwards(instanceDir)
	if err != nil {
		return err
	}

	forwards.Forwards = append(forwards.Forwards, entry)
	return SaveForwards(instanceDir, forwards)
}

// RemoveForward removes a forward from the forwards file by host port.
func RemoveForward(instanceDir string, hostPort int) error {
	forwards, err := LoadForwards(instanceDir)
	if err != nil {
		return err
	}

	filtered := make([]ForwardEntry, 0, len(forwards.Forwards))
	for _, f := range forwards.Forwards {
		if f.HostPort != hostPort {
			filtered = append(filtered, f)
		}
	}
	forwards.Forwards = filtered

	return SaveForwards(instanceDir, forwards)
}

// FindForwardByHostPort finds a forward entry by host port.
func FindForwardByHostPort(instanceDir string, hostPort int) (*ForwardEntry, error) {
	forwards, err := LoadForwards(instanceDir)
	if err != nil {
		return nil, err
	}

	for _, f := range forwards.Forwards {
		if f.HostPort == hostPort {
			return &f, nil
		}
	}
	return nil, nil //nolint:nilnil // nil means no matching forward found
}

// tunnelFlag returns the ssh flag StartTunnel uses for entry: -R for a reverse
// (guest->host) forward, -L otherwise.
func tunnelFlag(entry ForwardEntry) string {
	if entry.Reverse {
		return "-R"
	}
	return "-L"
}

// tunnelMatches reports whether argv is an ssh tunnel for entry: argv[0] must
// be ssh, the forward spec must appear as a whole element directly after the
// entry's own -L/-R flag, and (when target is non-empty) the user@ip target
// must appear as a whole element. Matching whole argv elements rather than
// substrings keeps a forward and its mirrored reverse forward (identical spec
// strings, opposite flags) apart, and keeps guest port 22 from matching a
// tunnel to 2222.
func tunnelMatches(argv []string, entry ForwardEntry, target string) bool {
	if len(argv) == 0 || filepath.Base(argv[0]) != "ssh" {
		return false
	}
	flag, spec := tunnelFlag(entry), ForwardArg(entry)
	foundSpec, foundTarget := false, target == ""
	for i := 1; i < len(argv); i++ {
		if argv[i] == flag && i+1 < len(argv) && argv[i+1] == spec {
			foundSpec = true
		}
		if argv[i] == target {
			foundTarget = true
		}
	}
	return foundSpec && foundTarget
}

// processInfoFn is a test seam over the platform-specific processInfo.
var processInfoFn = processInfo

// processIsTunnel reports whether pid is an ssh tunnel for entry (see
// tunnelMatches) owned by the current user. The owner check stops another
// local user from planting a look-alike process that abox would adopt as its
// tunnel (and then skip restarting, or later signal). A vanished or unreadable
// process does not match.
func processIsTunnel(pid int, entry ForwardEntry, target string) bool {
	argv, uid, err := processInfoFn(pid)
	if err != nil || uid != os.Getuid() {
		return false
	}
	return tunnelMatches(argv, entry, target)
}

// FindTunnelPID returns the PID of a live ssh tunnel for entry against the
// instance's user@ip target. Candidate enumeration is platform-specific (see
// the pid_{linux,darwin,other}.go variants) because there is no portable
// process table: Linux scans /proc, darwin asks pgrep for ssh processes.
func FindTunnelPID(user, ip string, entry ForwardEntry) (int, error) {
	target := sshutil.Target(user, ip)
	pids, err := candidatePIDs()
	if err != nil {
		return 0, err
	}
	for _, pid := range pids {
		if processIsTunnel(pid, entry, target) {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("%w for %s %s %s", ErrNoTunnel, tunnelFlag(entry), ForwardArg(entry), target)
}

// ErrNoTunnel is returned by FindTunnelPID when the process table was read
// successfully and holds no matching tunnel, as opposed to a lookup failure.
var ErrNoTunnel = errors.New("no ssh tunnel process found")

// IsTunnelPID reports whether the recorded pid is still entry's ssh tunnel.
// Use it instead of a bare liveness check before signalling or trusting a
// recorded PID: records outlive their tunnels (e.g. across stop/start), and a
// recycled PID now belonging to an unrelated process must not be killed. The
// user@ip target comes from config, so no reachable VM is needed; checking it
// keeps a recycled PID that landed on another instance's identical tunnel from
// matching.
func IsTunnelPID(pid int, user, ip string, entry ForwardEntry) bool {
	return pid > 0 && processIsTunnel(pid, entry, sshutil.Target(user, ip))
}

// StopTunnel terminates entry's ssh tunnel: the recorded PID if it still is the
// tunnel, else any live tunnel found by cmdline match (the record can go stale
// while the tunnel lives on under another PID). No tunnel is not an error.
func StopTunnel(user, ip string, entry ForwardEntry) error {
	pid := entry.PID
	if !IsTunnelPID(pid, user, ip, entry) {
		found, err := FindTunnelPID(user, ip, entry)
		if errors.Is(err, ErrNoTunnel) {
			return nil
		}
		if err != nil {
			return err
		}
		pid = found
	}
	return TerminateTunnelPID(pid, user, ip, entry)
}

// TerminateTunnelPID sends SIGTERM to a verified tunnel PID and waits briefly
// for it to exit (escalating to SIGKILL), so its listen port is free before a
// replacement tunnel binds it — with ExitOnForwardFailure a still-bound port
// would make the replacement fail. The PID is re-verified as entry's tunnel
// before SIGKILL, so a PID recycled during the wait is never killed.
func TerminateTunnelPID(pid int, user, ip string, entry ForwardEntry) error {
	if err := procutil.TerminatePID(pid); err != nil {
		if procutil.IsNotExistErr(err) {
			return nil
		}
		return err
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if !IsTunnelPID(pid, user, ip, entry) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !IsTunnelPID(pid, user, ip, entry) {
		return nil
	}
	if err := procutil.KillPID(pid); err != nil && !procutil.IsNotExistErr(err) {
		return err
	}
	return nil
}

// UpdateForwardPID updates the PID for an existing forward entry identified by host port.
func UpdateForwardPID(instanceDir string, hostPort int, newPID int) error {
	forwards, err := LoadForwards(instanceDir)
	if err != nil {
		return err
	}

	for i := range forwards.Forwards {
		if forwards.Forwards[i].HostPort == hostPort {
			forwards.Forwards[i].PID = newPID
			return SaveForwards(instanceDir, forwards)
		}
	}

	return fmt.Errorf("no forward found for host port %d", hostPort)
}

// ForwardArg returns the ssh -L/-R forwarding argument for entry
// (e.g. "localhost:8080:localhost:80"). It is the tunnel's cmdline fingerprint:
// StartTunnel passes it to ssh, and FindLiveTunnelPID matches running processes
// against it, so the two can never drift.
func ForwardArg(entry ForwardEntry) string {
	if entry.Reverse {
		return fmt.Sprintf("localhost:%d:localhost:%d", entry.GuestPort, entry.HostPort)
	}
	return fmt.Sprintf("localhost:%d:localhost:%d", entry.HostPort, entry.GuestPort)
}

// FindLiveTunnelPID reports the PID of a live SSH tunnel process for entry by
// matching BOTH its forward argument and the instance's user@ip ssh target
// (the exact string StartTunnel puts on the ssh command line) in the process
// table. Unlike a bare liveness check on the recorded PID, a cmdline match is
// immune to PID reuse: a recycled PID belonging to an unrelated process is not
// mistaken for the tunnel. And unlike matching the forward spec alone, the
// target requirement prevents adopting an unrelated ssh (another instance's
// mirrored forward, or the user's own tunnel elsewhere) — whose PID, once
// recorded, `abox forward remove` would later kill.
//
// A failed process-table read is returned as an error rather than reported as
// "not live", so callers don't start a duplicate next to a live tunnel.
func FindLiveTunnelPID(user, ip string, entry ForwardEntry) (int, bool, error) {
	pid, err := FindTunnelPID(user, ip, entry)
	if errors.Is(err, ErrNoTunnel) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return pid, true, nil
}

// StartTunnel spawns an SSH tunnel for the given forward entry and returns the PID.
func StartTunnel(paths *config.Paths, user, ip string, entry ForwardEntry) (int, error) {
	sshArgs := sshutil.CommonOptions(paths)
	// Bound the connection phase so a stalled auth can't hang StartTunnel before
	// ssh -f forks (which happens only after authentication).
	sshArgs = append(sshArgs, sshutil.ConnectTimeoutOptions()...)
	sshArgs = append(sshArgs, sshutil.TunnelOptions()...)

	sshArgs = append(sshArgs, tunnelFlag(entry), ForwardArg(entry))
	sshArgs = append(sshArgs, "-N", "-f", sshutil.Target(user, ip))

	cmd := exec.Command("ssh", sshArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("failed to create SSH tunnel: %w", err)
	}

	// Match on the flag, forward spec and target so a concurrent identical
	// forward against another instance cannot be picked up by mistake.
	pid, err := WaitForTunnel(10*time.Second, user, ip, entry)
	if err != nil {
		return 0, fmt.Errorf("SSH tunnel failed to start: %w", err)
	}

	return pid, nil
}

// WaitForTunnel waits for the ssh tunnel process for entry to start and
// returns its PID.
func WaitForTunnel(timeout time.Duration, user, ip string, entry ForwardEntry) (int, error) {
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		pid, err := FindTunnelPID(user, ip, entry)
		if err == nil {
			return pid, nil
		}
		time.Sleep(100 * time.Millisecond)
	}

	return 0, errors.New("timeout waiting for SSH process")
}

// CleanupForwards kills all active forwards and clears the forwards file.
func CleanupForwards(user, ip, instanceDir string) error {
	forwards, err := LoadForwards(instanceDir)
	if err != nil {
		return nil //nolint:nilerr // file doesn't exist or is corrupt; nothing to clean up
	}

	for _, f := range forwards.Forwards {
		_ = StopTunnel(user, ip, f)
	}

	// Clear the forwards file
	return SaveForwards(instanceDir, &ForwardsFile{Forwards: []ForwardEntry{}})
}
