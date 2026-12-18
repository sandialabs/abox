// Package instance provides helper functions for loading and validating instances.
package instance

import (
	"fmt"
	"strings"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
)

// LoadRequired checks that an instance exists, loads its configuration, and
// refuses instances this version does not manage (see RequireCurrent).
func LoadRequired(name string) (*config.Instance, *config.Paths, error) {
	inst, paths, err := LoadAny(name)
	if err != nil {
		return nil, nil, err
	}
	if err := RequireCurrent(inst); err != nil {
		return nil, nil, err
	}
	return inst, paths, nil
}

// LoadAny is LoadRequired without the RequireCurrent gate. Only the salvage
// path (export, remove) and read-only commands (status, config view, doctor,
// listings) use it, so a pre-v0.11 instance stays inspectable and removable.
func LoadAny(name string) (*config.Instance, *config.Paths, error) {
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

// EnsureStopped errors (with a stop hint) unless the instance's VM is
// positively known to be halted (stopped or crashed). Commands that archive,
// move, or snapshot the disk call this before touching storage, so it fails
// closed: an unknown state (a guest-initiated pmsuspended, a failed state
// query) may still have QEMU holding the disk open and is refused too.
func EnsureStopped(vm backend.VMManager, name string) error {
	state := backend.EffectiveState(vm, name)
	if state.Halted() {
		return nil
	}
	var detail string
	hint := "Stop it first: abox stop " + name
	switch state { //nolint:exhaustive // halted states returned above
	case backend.VMStatePaused:
		detail = PauseDetail(vm, name)
	case backend.VMStateShutdown:
		detail = "still shutting down"
	case backend.VMStateRunning:
		detail = "running"
	default:
		detail = "in an unknown state (could not confirm it is stopped)"
		hint = "Check the VM state (libvirt: `virsh -c qemu:///system domstate --reason <domain>`; a guest-suspended VM shows \"pmsuspended\") and make sure it is shut off before retrying."
	}
	return &errhint.ErrHint{
		Err:  fmt.Errorf("instance %q is %s", name, detail),
		Hint: hint,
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
