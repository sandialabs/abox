//go:build linux

package libvirt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/errhint"
	"github.com/sandialabs/abox/internal/fsutil"
	"github.com/sandialabs/abox/internal/images"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/qemuimg"
	"github.com/sandialabs/abox/internal/sysutil"
	"github.com/sandialabs/abox/internal/timeout"
)

// Storage modes for the per-user libvirt storage tree. The tree lives outside
// $HOME under a root the privilege helper created owned by the caller and setgid
// to the QEMU runtime group — AND the privileged helper also provisions the
// shared "instances"/"base" subdirectories directly beneath it setgid (see
// sharedStorageSubdirs in internal/privilege/storage_linux.go), because an
// unprivileged, non-group-member chmod can never safely set OR reassert the
// setgid bit (see prepareDir). Because every directory in that chain is setgid,
// every directory and file the calling user creates beneath it inherits that
// group automatically at creation time, so the QEMU process reads/writes
// images by group membership — no ACLs, no $HOME traversal, and (critically)
// no unprivileged chmod of any directory's setgid bit, ever.
const (
	// storageDirMode: setgid (propagate the QEMU group to new entries), owner
	// rwx, group r-x (the VM process traverses + lists), nothing for others.
	storageDirMode = os.ModeSetgid | 0o750
	// diskFileMode: the writable CoW disk — owner rw, group rw, nothing for
	// others. The group needs WRITE, not just read: libvirt's own pre-start
	// accessibility check (surfaced by `virsh start` as "Cannot access storage
	// file ... (as uid:X, gid:Y): Permission denied") runs BEFORE
	// dynamic_ownership's chown-to-QEMU-user takes effect, and evaluates the
	// file's pre-chown owner/mode. At that point the file is still owned by the
	// calling user, so only the group bits apply — and the writable layer needs
	// W_OK. (This holds regardless of dynamic_ownership=0/1 — see
	// docs/privilege-helper.md.)
	diskFileMode = 0o660
	// roFileMode: a read-only image/ISO (base backing file, cloud-init) — owner
	// rw, group r (the VM process reads it), nothing for others.
	roFileMode = 0o640
)

// DiskManager implements backend.DiskManager for libvirt.
//
// Per-instance disk operations (create/copy/import/qemu-img) run unprivileged as
// the calling user in the per-user storage tree. The ONE privileged step —
// provisioning that tree's root (owned by the caller, setgid to the QEMU group)
// — is delegated to the injected storageProvider, so the QEMU runtime user can
// reach the images via group membership without any ACLs.
type DiskManager struct {
	storageProvider backend.StorageEnforcerProvider
}

// ensureStorageRoot provisions the instance's storage root via the privilege
// helper (idempotent). The root is the instance's persisted storage_dir — so an
// existing instance keeps working after the user changes their configured
// storage_dir — falling back to the default per-user root. No-op when no
// provider is injected (e.g. unit tests using a temp storage dir), which keeps
// the disk paths unit-testable without a helper.
func (m *DiskManager) ensureStorageRoot(ctx context.Context, inst *config.Instance) error {
	if m.storageProvider == nil {
		return nil
	}
	root := config.LibvirtStorageDir()
	if inst != nil && inst.StorageDir != "" {
		root = inst.StorageDir
	}
	if root != config.LibvirtStorageDir() {
		// A user-configured root must exist and be owned by the caller before
		// the helper will group-share it with the QEMU process; create it as
		// the calling user. Its mode is converged by the helper. Only the leaf
		// is created: MkdirAll would create missing parents 0750, which the
		// helper's traversal check then rejects, so a missing parent is the
		// user's to create with the permissions they want.
		parent := filepath.Dir(root)
		if _, err := os.Stat(parent); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("parent directory %s of storage_dir %s does not exist; create it first", parent, root)
			}
			return fmt.Errorf("failed to stat storage root parent %s: %w", parent, err)
		}
		if err := os.Mkdir(root, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("failed to create storage root %s: %w", root, err)
		}
	}
	enforcer, err := m.storageProvider()
	if err != nil {
		return fmt.Errorf("failed to obtain storage provider: %w", err)
	}
	if err := enforcer.EnsureStorageRoot(ctx, root); err != nil {
		return fmt.Errorf("failed to prepare storage root: %w", err)
	}
	return nil
}

// prepareDir creates dir (a leaf under the shared "instances"/"base" level,
// e.g. the per-instance disk dir) if absent. It does NOT chmod anything: the
// shared "instances"/"base" directories themselves are provisioned setgid by
// the privileged helper's EnsureStorageRoot (called by every caller of
// prepareDir before it, via ensureStorageRoot), so by the time this runs, dir's
// parent already exists and is already setgid to the QEMU group. Linux
// propagates BOTH the setgid bit and the group to a new directory created
// inside a setgid parent automatically and unconditionally, with no privilege
// needed — that inheritance is what gives dir the right group here.
//
// Deliberately no chmod: an unprivileged, non-group-member chmod call
// unconditionally clears S_ISGID on return (see chmod(2)) — true even when the
// call "merely reasserts" a mode dir already has. The calling user is never a
// member of the QEMU group, so any such chmod here would immediately undo the
// setgid bit dir just correctly inherited, causing every file subsequently
// created inside it (disk.qcow2, cidata.iso, ...) to fall back to the caller's
// own primary group instead of the QEMU group — exactly the bug this comment
// is here to prevent reintroducing. Since there is no later chmod to fix up the
// permission bits either, MkdirAll runs under umask 0 so dir's mode lands
// exactly as storageDirMode.Perm() regardless of the caller's ambient umask —
// otherwise a restrictive umask (e.g. 0o077) would strip the group r-x the QEMU
// process needs to traverse/read dir, with no safe way to add it back.
func prepareDir(dir string) error {
	var err error
	sysutil.WithUmask(0, func() {
		err = os.MkdirAll(dir, storageDirMode.Perm())
	})
	return err
}

// lstatNoSymlink stats path without following symlinks and fails closed if it is
// one. A plain os.Chmod follows symlinks, so a symlink planted at an image path
// (disk/base/ISO) would redirect the mode change onto its target. These paths
// live in the caller's own storage tree, but guarding here keeps the
// group-readable modes from ever being applied through a link. Shared by the
// chmod* helpers so both enforce the same no-symlink invariant.
func lstatNoSymlink(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to chmod symlink %s", path)
	}
	return info, nil
}

// chmodNoFollow chmods path only if it is a regular file, refusing symlinks.
//
// mode varies by call site: diskFileMode (0660, the writable CoW disk needs
// group-write — see its comment) vs roFileMode (0640, read-only sources only
// need group-read).
func chmodNoFollow(path string, mode os.FileMode) error {
	if _, err := lstatNoSymlink(path); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// chmodIfOwned chmods a regular file to mode, but only when the calling user
// still owns it; otherwise it is a no-op (logged at debug).
//
// This exists for the every-boot EnsureAccess path. After a prior VM start,
// libvirtd dynamic_ownership=1 chowns disk/CDROM sources to the QEMU runtime
// user, and readonly sources (the base backing file, the cloud-init ISO) are NOT
// chowned back on shutdown (libvirt only restores writable, exclusive images).
// The unprivileged caller then can neither chmod such a file (chmod by a
// non-owner is EPERM) nor needs to: libvirt left the MODE intact and the QEMU
// process reaches the file as its new owner. Treating that as fatal would break
// every restart, so we skip it. The legitimate repair case — a file the caller
// still owns whose mode drifted (remount without acl, restore-from-backup) — is
// unaffected. A file the caller lost that ALSO lost its mode/group is out of
// scope here and must be repaired by hand, as
// EnsureAccess's doc comment notes. Symlinks are refused (fail closed) like
// chmodNoFollow. mode varies by call site (diskFileMode vs roFileMode — see
// chmodNoFollow).
func chmodIfOwned(path string, mode os.FileMode) error {
	info, err := lstatNoSymlink(path)
	if err != nil {
		return err
	}
	if uid, _, ok := sysutil.FileOwner(info); !ok || uid != os.Getuid() {
		logging.Debug("skipping chmod of file not owned by caller (libvirt dynamic ownership)", "path", path)
		return nil
	}
	return os.Chmod(path, mode)
}

// Create creates a new disk image from a base image using copy-on-write.
func (m *DiskManager) Create(ctx context.Context, inst *config.Instance, paths *config.Paths) error {
	if err := m.ensureStorageRoot(ctx, inst); err != nil {
		return err
	}
	// Ensure disk directory exists (setgid; group inherited from the root so the
	// QEMU process can traverse+read).
	if err := prepareDir(paths.DiskDir); err != nil {
		return fmt.Errorf("failed to create disk directory: %w", err)
	}

	// Determine base image path
	baseImage := filepath.Join(paths.BaseImages, inst.Base+".qcow2")

	// Shared lock: allows concurrent creates, blocks during base remove
	unlock, lockErr := images.LockBaseImage(baseImage, images.LockShared)
	if lockErr != nil {
		return fmt.Errorf("failed to lock base image: %w", lockErr)
	}
	defer unlock.Close()

	// Create CoW disk from base
	createCtx, createCancel := context.WithTimeout(ctx, timeout.Default)
	defer createCancel()

	if err := qemuimg.Create(createCtx, baseImage, paths.Disk, inst.Disk); err != nil {
		return fmt.Errorf("failed to create disk: %w", err)
	}

	// The disk inherits the QEMU group from the setgid dir; give the group
	// read+write (libvirt's pre-start accessibility check runs before dynamic
	// ownership chowns the disk to the QEMU user — see diskFileMode), and deny
	// others.
	if err := chmodNoFollow(paths.Disk, diskFileMode); err != nil {
		return fmt.Errorf("failed to set disk permissions: %w", err)
	}

	return nil
}

// Delete removes a disk image.
func (m *DiskManager) Delete(ctx context.Context, paths *config.Paths) error {
	// Invariant: DiskDir = <validated storage>/instances/<name>, and
	// config.validateStorageDir guarantees the storage dir is absolute and free of
	// ".." traversal — so this RemoveAll cannot escape the instance's own storage
	// tree.
	if err := os.RemoveAll(paths.DiskDir); err != nil {
		return fmt.Errorf("failed to delete disk: %w", err)
	}
	return nil
}

// EnsureBaseImage ensures the base image exists in the backend image store.
// If the image is only in user cache, it copies it to the storage location.
func (m *DiskManager) EnsureBaseImage(ctx context.Context, inst *config.Instance, paths *config.Paths) error {
	if err := m.ensureStorageRoot(ctx, inst); err != nil {
		return err
	}
	storedBaseImage := filepath.Join(paths.BaseImages, inst.Base+".qcow2")
	userBaseImage := filepath.Join(paths.UserBaseImages, inst.Base+".qcow2")

	// Common case: already in storage AND owned by the calling user. Repair the
	// mode (idempotent; chmod to group-readable also fixes an image left
	// non-owner-readable or 0o644 by an older version) without touching the cache.
	if info, err := os.Stat(storedBaseImage); err == nil {
		if uid, _, ok := sysutil.FileOwner(info); ok && uid == os.Getuid() {
			if err := chmodNoFollow(storedBaseImage, roFileMode); err != nil {
				return err
			}
			recordStoredBase(storedBaseImage)
			return nil
		}
		// Stored base we do not own: after any VM run it belongs to the QEMU user
		// (see chmodIfOwned), and an older version could leave a root-owned one. We
		// cannot chmod it, so both the base lock (LockBaseImage's os.Open) and QEMU
		// fail with an opaque "permission denied". Self-heal by re-copying from the
		// user cache below, which installBase only does when the cache still holds
		// the same image; if the cache is gone, surface an actionable error instead.
		if _, err := os.Stat(userBaseImage); err != nil {
			return &errhint.ErrHint{
				Err:  fmt.Errorf("stored base image %s is not owned by you and cannot be repaired", storedBaseImage),
				Hint: "remove the stale image (may need sudo) and re-download: abox base rm " + inst.Base + " && abox base pull " + inst.Base,
			}
		}
		logging.Debug("stored base image not owned by caller; repairing from user cache")
	} else if _, err := os.Stat(userBaseImage); err != nil {
		return &errhint.ErrHint{
			Err:  fmt.Errorf("base image not found: %s", inst.Base),
			Hint: "Download with: abox base pull " + inst.Base,
		}
	}

	// Copy from user cache to storage location.
	logging.Debug("copying base image to storage directory")

	if err := prepareDir(paths.BaseImages); err != nil {
		return fmt.Errorf("failed to create base images directory: %w", err)
	}

	if err := installBase(userBaseImage, storedBaseImage); err != nil {
		if errors.Is(err, errBaseDiffers) {
			return &errhint.ErrHint{
				Err: fmt.Errorf("stored base image %s is not the %s image now in the download cache, and cannot be read to keep using it", storedBaseImage, inst.Base),
				Hint: "Instances already created from " + inst.Base + " are built on the stored image; replacing it would corrupt their disks.\n" +
					"To keep it (new instances will use it too): `sudo chown \"$USER\" " + storedBaseImage + "`.\n" +
					"To use the downloaded image instead, first remove the instances built on the stored one, then `rm -f " + storedBaseImage + "`.",
			}
		}
		return fmt.Errorf("failed to copy base image: %w", err)
	}

	logging.Debug("base image copied successfully")
	return nil
}

// EnsureAccess re-asserts the QEMU runtime user's access to an existing
// instance's disk, base image, and cloud-init ISO before VM boot (idempotent):
// it ensures the per-user storage root exists (provisioning it via the helper if
// absent) and re-applies the group-readable MODES on the image files.
//
// This is the unprivileged every-boot path, so it only fixes FILE modes — it
// does NOT chgrp (an unprivileged caller cannot) and it does NOT chmod the
// instance dir itself: unlike a file's permission bits, a directory's setgid
// bit cannot be safely reasserted by an unprivileged, non-group-member caller
// (chmod unconditionally clears S_ISGID in that case — see prepareDir), so
// doing so here would silently break group inheritance for every file created
// in that dir afterward. The dir's setgid bit is established once, correctly,
// by inheritance from its setgid parent at creation time (see prepareDir) and
// never needs reasserting. If a restore-from-backup dropped the QEMU GROUP off
// the files OR the dir's setgid bit, abox has no repair path; it must be fixed
// by hand (see docs/privilege-helper.md).
func (m *DiskManager) EnsureAccess(ctx context.Context, inst *config.Instance, paths *config.Paths) error {
	if err := m.ensureStorageRoot(ctx, inst); err != nil {
		return err
	}
	// Per-file modes are re-asserted only for files the caller still owns: a prior
	// boot may have left a readonly source (base image, ISO) owned by the QEMU user
	// via libvirt dynamic ownership, which we cannot and need not chmod (see
	// chmodIfOwned). The writable disk is normally chowned back on shutdown, so its
	// chmod usually applies; guarding it too keeps the path robust if it was not.
	if err := chmodIfOwned(paths.Disk, diskFileMode); err != nil {
		return fmt.Errorf("failed to set disk permissions: %w", err)
	}
	baseImage := filepath.Join(paths.BaseImages, inst.Base+".qcow2")
	if _, err := os.Stat(baseImage); err == nil {
		if err := chmodIfOwned(baseImage, roFileMode); err != nil {
			return fmt.Errorf("failed to set base image permissions: %w", err)
		}
	}
	if _, err := os.Stat(paths.CloudInitISO); err == nil {
		if err := chmodIfOwned(paths.CloudInitISO, roFileMode); err != nil {
			return fmt.Errorf("failed to set cloud-init ISO permissions: %w", err)
		}
	}
	return nil
}

// Import imports an existing disk image into backend-managed storage.
// Creates the disk directory, copies the disk, and for snapshot imports,
// rebases the disk to the local base image.
func (m *DiskManager) Import(ctx context.Context, src string, inst *config.Instance, paths *config.Paths, snapshot bool) error {
	if err := m.ensureStorageRoot(ctx, inst); err != nil {
		return err
	}
	// Ensure disk directory exists (setgid; group inherited from the root).
	if err := prepareDir(paths.DiskDir); err != nil {
		return fmt.Errorf("failed to create disk directory: %w", err)
	}

	// Reject any external reference the imported disk would keep and libvirt/QEMU
	// would follow at boot as the (more-privileged) libvirt-qemu runtime user. A
	// snapshot import legitimately carries a backing-file pointer — rebased onto the
	// local base below — so tolerate that here; but a qcow2 external data-file
	// pointer is an independent host-path reference that rebase does NOT touch, so it
	// is rejected in BOTH modes. This runs in snapshot mode too because
	// manifest.Snapshot is attacker-controlled and Rebase (-u) only rewrites the
	// backing pointer, not a data-file.
	if err := qemuimg.RejectExternalReferences(ctx, src,
		"an imported disk must be self-contained",
		"flatten the image first: qemu-img convert -O qcow2 <src> <flat.qcow2>",
		qemuimg.ExternalRefOpts{AllowBackingFile: snapshot}); err != nil {
		return err
	}

	if snapshot {
		if err := m.importSnapshotDisk(ctx, src, inst, paths); err != nil {
			return err
		}
	} else {
		// A non-snapshot import must be self-contained: convert (flatten) rather than
		// byte-copy, so the stored disk provably carries no backing- or data-file
		// pointer regardless of who opens it later. The guard above already rejected
		// a data-file, so this convert cannot read a host file through one.
		if err := qemuimg.Convert(ctx, src, paths.Disk, false); err != nil {
			return fmt.Errorf("failed to import disk: %w", err)
		}
	}

	// The imported disk is the writable CoW layer; give the QEMU group (inherited
	// from the setgid dir) read+write (see diskFileMode) and deny others.
	if err := chmodNoFollow(paths.Disk, diskFileMode); err != nil {
		return fmt.Errorf("failed to set disk permissions: %w", err)
	}
	return nil
}

// importSnapshotDisk imports a snapshot (CoW delta) disk: because it is backed by
// the local base image it cannot be flattened, so the delta is copied verbatim
// and its backing pointer repointed at the local base. The imported disk reads
// through that base at runtime, so QEMU needs read access to it (it is not granted
// via EnsureBaseImage on this path).
func (m *DiskManager) importSnapshotDisk(ctx context.Context, src string, inst *config.Instance, paths *config.Paths) error {
	if err := fsutil.CopyFile(src, paths.Disk); err != nil {
		return fmt.Errorf("failed to copy disk: %w", err)
	}
	baseImage := filepath.Join(paths.BaseImages, inst.Base+".qcow2")
	if err := qemuimg.Rebase(ctx, paths.Disk, baseImage); err != nil {
		return fmt.Errorf("failed to rebase disk: %w", err)
	}
	// The base may legitimately be absent on this path; only fix its mode if
	// present, and only if we still own it (a VM run leaves it owned by the QEMU
	// user, mode intact — see chmodIfOwned).
	if _, err := os.Stat(baseImage); err == nil {
		if err := chmodIfOwned(baseImage, roFileMode); err != nil {
			return fmt.Errorf("failed to set base image permissions: %w", err)
		}
	}
	return nil
}

// Export exports a disk image to a local destination path.
// If snapshot is true, copies the raw CoW layer. Otherwise, flattens
// the disk by merging it with its backing file.
func (m *DiskManager) Export(ctx context.Context, dst string, paths *config.Paths, snapshot bool) error {
	if snapshot {
		return fsutil.CopyFile(paths.Disk, dst)
	}
	// Flattening reads the base image the disk is layered on, which a previous
	// VM run may have left unreadable to us.
	if backing, err := qemuimg.BackingFile(ctx, paths.Disk); err == nil && backing != "" {
		if err := repairUnreadableBase(backing, paths); err != nil {
			return err
		}
	}
	// Flatten: merge the CoW layer with its backing file into a standalone,
	// compressed qcow2.
	return qemuimg.Convert(ctx, paths.Disk, dst, true)
}

// repairUnreadableBase makes a stored base image readable by the caller again
// when a VM run has taken it away. libvirtd's dynamic ownership chowns a
// running VM's disks to the QEMU user and does not chown read-only ones (the
// base) back on shutdown; the file keeps mode 0640 and the QEMU group, so a
// caller outside that group can no longer read it. QEMU can, so starting works
// and only reading the base ourselves (export's flatten) fails.
//
// The caller still owns the directory, so the file can be replaced with the
// copy in the user's download cache, as EnsureBaseImage does for a stored base
// it does not own. Replacing a backing file with different content would
// corrupt every disk layered on it, so this only happens when the cached image
// has the same size; otherwise the error says how to regain access.
//
// A backing file outside the instance's base store, or one that fails to open
// for any other reason, is left to qemu-img to report.
func repairUnreadableBase(backing string, paths *config.Paths) error {
	if filepath.Dir(backing) != filepath.Clean(paths.BaseImages) {
		return nil
	}
	f, err := os.Open(backing)
	if err == nil {
		return f.Close()
	}
	if !errors.Is(err, fs.ErrPermission) {
		return nil
	}

	cached := filepath.Join(paths.UserBaseImages, filepath.Base(backing))
	logging.Debug("stored base image not readable by caller; replacing it from the user cache", "path", backing)
	err = installBase(cached, backing)
	if errors.Is(err, errBaseDiffers) || errors.Is(err, fs.ErrNotExist) {
		return &errhint.ErrHint{
			Err: fmt.Errorf("base image %s is not readable: a VM run left it owned by the QEMU user", backing),
			Hint: "Take it back with `sudo chown \"$USER\" " + backing + "`, or export with --snapshot, " +
				"which does not read the base image.",
		}
	}
	if err != nil {
		return fmt.Errorf("failed to restore base image %s: %w", backing, err)
	}
	return nil
}

// errBaseDiffers is installBase refusing to replace a stored base image with a
// cached image that is not the same image.
var errBaseDiffers = errors.New("the cached image differs from the stored base image")

// installBase copies a base image from the user cache into the base store,
// group-readable for QEMU, and records its digest beside it.
//
// When a stored image is already there, it is replaced only by the same image.
// Disks are layered on the stored image, so different content under the same
// name would corrupt them, and the cache can change under that name whenever
// the user pulls again. "The same" is decided by the digest recorded when the
// stored image was installed (see images.ReadDigestRecord), compared with the
// digest of the bytes about to be renamed into place. A stored image without a
// record (installed by an earlier version, or by `abox base import`) has only
// its size to go by; that is a weaker test, and it is replaced by the record
// the first time the image is installed or found readable.
func installBase(cached, stored string) error {
	accept, err := sameAsStored(cached, stored)
	if err != nil {
		return err
	}
	digest, written, err := fsutil.CopyFileChecked(cached, stored, accept)
	if err != nil {
		return err
	}
	// The base is the CoW disk's read-only backing file; the QEMU group (inherited
	// from the setgid dir) needs read.
	if err := chmodNoFollow(stored, roFileMode); err != nil {
		return fmt.Errorf("failed to set base image permissions: %w", err)
	}
	if err := images.WriteDigestRecord(stored, digest, written); err != nil {
		logging.Debug("could not record the stored base image's digest", "path", stored, "error", err)
	}
	return nil
}

// sameAsStored returns the check installBase applies to the digest of what it
// is about to install. It accepts anything when nothing is stored yet, or when
// the stored image has no record and the cached one has passed on size alone.
func sameAsStored(cached, stored string) (accept func(got string) error, err error) {
	anything := func(string) error { return nil }
	info, err := os.Lstat(stored)
	if err != nil {
		return anything, nil //nolint:nilerr // nothing stored: nothing to compare with
	}
	if want, ok := images.ReadDigestRecord(stored); ok {
		return func(got string) error {
			if got != want {
				return errBaseDiffers
			}
			return nil
		}, nil
	}
	c, err := os.Stat(cached)
	if err != nil {
		return nil, err
	}
	if c.Size() != info.Size() {
		return nil, errBaseDiffers
	}
	return anything, nil
}

// recordStoredBase writes the digest record of a stored base image that has
// none, while the image can still be read. Best-effort: without a record the
// image is merely compared by size if it ever has to be replaced.
func recordStoredBase(stored string) {
	if _, ok := images.ReadDigestRecord(stored); ok {
		return
	}
	f, err := os.Open(stored)
	if err != nil {
		return
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return
	}
	info, err := f.Stat()
	if err != nil {
		return
	}
	if err := images.WriteDigestRecord(stored, hex.EncodeToString(h.Sum(nil)), info); err != nil {
		logging.Debug("could not record the stored base image's digest", "path", stored, "error", err)
	}
}

// Disk copying is handled by fsutil.CopyFile (reflink fast path + buffered
// fallback, with a regular-file guard).
