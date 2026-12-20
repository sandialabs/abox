package instance

import (
	"fmt"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
)

// RequireMigrated returns an actionable error when an instance still uses the
// legacy root-owned disk location (abox v0.9 and earlier). Its disk cannot be
// read or deleted unprivileged, and v0.11 no longer ships `abox migrate`, so the
// salvage commands (export, remove) refuse it and point at abox v0.10.x, whose
// migrate moves it into per-user storage.
func RequireMigrated(inst *config.Instance, paths *config.Paths) error {
	if !config.IsLegacyStorage(inst, paths) {
		return nil
	}
	return &errhint.ErrHint{
		Err: fmt.Errorf("instance %q uses the root-owned disk location %s from abox v0.9 or earlier", inst.Name, config.LibvirtImagesDir),
		Hint: "Move it into per-user storage first with abox v0.10.x: `abox migrate " + inst.Name + "`.\n" +
			"To discard it instead, delete its files manually: `sudo rm -rf " + paths.DiskDir + "` and `rm -rf " + paths.Instance + "`.",
	}
}

// RequireCurrent refuses instances whose host objects v0.11 does not manage:
// libvirt instances created by abox v0.10.x or earlier (old shared resource
// names), and instances whose per-user names belong to another uid. Every
// command that operates on an instance gates on this via LoadRequired; only the
// salvage path (export, remove) and read-only commands use LoadAny instead.
func RequireCurrent(inst *config.Instance) error {
	switch {
	case inst.IsPreV011():
		return &errhint.ErrHint{
			Err: fmt.Errorf("instance %q was created by abox v0.10 or earlier and uses shared resource names that this version no longer manages", inst.Name),
			Hint: fmt.Sprintf("To keep it: `abox export %[1]s`, then `abox remove %[1]s`, then `abox import <archive>`.\n"+
				"To discard it: `abox remove %[1]s`.\n"+
				"If its VM is still running, shut it down first: `virsh -c qemu:///system shutdown %[2]s`.",
				inst.Name, config.LegacyDomainName(inst.Name)),
		}
	case inst.HasForeignNames():
		return &errhint.ErrHint{
			Err:  fmt.Errorf("instance %q records resource names (bridge %s) that do not belong to the current user", inst.Name, inst.Bridge),
			Hint: "This usually means the instance directory was copied from another user or created by a pre-release build. Recreate it, or run abox as the user that created it.",
		}
	}
	return nil
}

// RequireOwnStorage refuses an instance whose disk lies in another user's
// storage: an instance directory copied from that user. Used by commands that
// would read the disk (export); remove instead discards only the copy.
func RequireOwnStorage(inst *config.Instance, paths *config.Paths) error {
	if !config.DiskInOtherUsersStorage(inst, paths) {
		return nil
	}
	return &errhint.ErrHint{
		Err: fmt.Errorf("instance %q's disk %s is in another user's storage", inst.Name, paths.Disk),
		Hint: "This instance directory was copied from another user; its disk and VM are theirs. " +
			"Run abox as that user, or discard the copy with `abox remove " + inst.Name + "`.",
	}
}
