// Package instance provides helper functions for loading and validating instances.
package instance

import (
	"fmt"
	"strings"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
)

// LoadRequired checks that an instance exists and loads its configuration.
// Returns an error if the instance does not exist.
func LoadRequired(name string) (*config.Instance, *config.Paths, error) {
	if !config.Exists(name) {
		return nil, nil, fmt.Errorf("instance %q does not exist", name)
	}

	inst, paths, err := config.Load(name)
	if err != nil {
		return nil, nil, err
	}

	return inst, paths, nil
}

// LoadRunning loads an instance's configuration and verifies the VM is running.
// The vm parameter is used to check if the VM is running via the backend interface.
// Returns an error if the instance does not exist or is not running.
func LoadRunning(name string, vm backend.VMManager) (*config.Instance, *config.Paths, error) {
	inst, paths, err := LoadRequired(name)
	if err != nil {
		return nil, nil, err
	}

	// Check paused explicitly: on libvirt a paused VM is not "running" (which
	// would misreport as stopped), while on vfkit the PID-liveness IsRunning
	// stays true (which would let callers like ssh proceed and hang).
	switch state := backend.EffectiveState(vm, name); {
	case state == backend.VMStatePaused:
		return nil, nil, &errhint.ErrHint{
			Err:  fmt.Errorf("instance %q is %s", name, PauseDetail(vm, name)),
			Hint: fmt.Sprintf("Run `abox start %s` to resume it.", name),
		}
	case state != backend.VMStateRunning:
		return nil, nil, fmt.Errorf("instance %q is not running", name)
	}

	return inst, paths, nil
}

// EnsureStopped errors (with a stop hint) while the instance's VM is still
// active (running, paused, or mid-shutdown). Commands that archive, move, or
// snapshot the disk call this before touching storage.
func EnsureStopped(vm backend.VMManager, name string) error {
	var detail string
	switch state := backend.EffectiveState(vm, name); state { //nolint:exhaustive // non-active states fall through to the default
	case backend.VMStatePaused:
		detail = PauseDetail(vm, name)
	case backend.VMStateShutdown:
		detail = "still shutting down"
	case backend.VMStateRunning:
		detail = "running"
	default:
		return nil
	}
	return &errhint.ErrHint{
		Err:  fmt.Errorf("instance %q is %s", name, detail),
		Hint: "Stop it first: abox stop " + name,
	}
}

// PauseDetail describes why a VM is paused, e.g. "paused (I/O error — the
// host disk may be full)" or just "paused" when the backend can't say.
func PauseDetail(vm backend.VMManager, name string) string {
	reason := backend.PauseReason(vm, name)
	if reason == "" {
		return "paused"
	}
	if strings.Contains(reason, "I/O error") {
		reason += " — the host disk may be full"
	}
	return fmt.Sprintf("paused (%s)", reason)
}

// GetIP returns the IP address for an instance, with fallback to the configured address.
// The vm parameter is used to query the VM's IP via the backend interface.
// Returns an error if no IP address can be determined.
func GetIP(inst *config.Instance, vm backend.VMManager) (string, error) {
	ip, err := vm.GetIP(inst.Name)
	if err != nil {
		// Fall back to configured IP
		ip = inst.IPAddress
	}

	if ip == "" {
		return "", fmt.Errorf("could not determine IP address for instance %q", inst.Name)
	}

	return ip, nil
}
