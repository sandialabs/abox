//go:build linux

package privilege

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/internal/validation"
)

// libvirtImagesParent is the shared parent for every user's abox disk storage.
// It MUST match config.LibvirtImagesDir; it is hardcoded here (not imported) so
// the privileged helper keeps no dependency on the config package and the path
// allowlist lives, explicit, in the trusted code.
const libvirtImagesParent = "/var/lib/libvirt/images/abox"

// qemuConfPath is libvirt's qemu config, the authoritative source of the QEMU
// runtime group when its `group = "..."` line is uncommented. The helper runs as
// root so (unlike the unprivileged client) it can read it. A var so tests can
// override.
var qemuConfPath = "/etc/libvirt/qemu.conf"

// knownQEMUUsers are the usual QEMU runtime user names by distribution
// (libvirt-qemu on Debian/Ubuntu, qemu on Fedora/Arch). The QEMU process's own
// primary group is preferred over the known-group fallback (qemuDiskGroups,
// defined in privilege.go) — that list is the last resort.
var knownQEMUUsers = []string{groupLibvirtQEMU, groupQEMU}

// storageRootMode is the per-user storage-root directory mode: setgid (so images
// created underneath inherit the QEMU group), owner rwx, group r-x (traverse +
// read, no write at the root), nothing for others.
const storageRootMode = os.ModeSetgid | 0o750

// EnsureStorageRoot idempotently provisions the caller's per-user disk storage
// root — <libvirtImagesParent>/<uid> — owned by the caller (the socket peer uid)
// and setgid to the QEMU runtime group. Every disk/dir the (unprivileged) client
// then creates underneath inherits that group via setgid, so the VM process
// reads them by group membership with no ACLs and no $HOME traversal. Runs as
// root in the helper. Idempotent: re-running converges owner and mode.
func (s *EgressServer) EnsureStorageRoot(_ context.Context, req *rpc.EnsureStorageRootReq) (*rpc.Empty, error) {
	// Derive the caller from the socket peer credentials (allowedUID), NOT from
	// the request, and require the requested path to be exactly that user's own
	// subdir. This makes the operation an allowlist of one: a client can never
	// provision another user's — or an arbitrary — directory.
	uid := s.allowedUID
	// regroup (a recursive chgrp of the caller's subtree) only existed for
	// `abox migrate`, removed in v0.11. Refuse it from an outdated client rather
	// than silently ignoring the request.
	if req.GetRegroup() {
		return nil, errors.New("regroup is no longer supported; abox and abox-helper versions must match")
	}
	want := filepath.Join(libvirtImagesParent, strconv.Itoa(uid))
	if filepath.Clean(req.GetPath()) != want {
		// Not the default root: the only other thing a caller may ask for is to
		// group-share a directory it already owns (a user-configured
		// storage_dir). That path is never created or chowned by root; see
		// ensureCallerOwnedRoot.
		if err := validation.ValidateStorageRoot(req.GetPath(), libvirtImagesParent); err != nil {
			return nil, fmt.Errorf("storage root %q not permitted; caller (uid %d) may only provision %q or a directory it owns: %w", req.GetPath(), uid, want, err)
		}
		return s.ensureCallerOwnedStorageRoot(req)
	}

	gid, groupName, err := resolveQEMUGroupGID()
	if err != nil {
		return nil, err
	}

	// Shared parent: root-owned, world-traversable (0o755) so every per-user root
	// under it is reachable, but not writable by non-root. It holds only per-user
	// roots, so it needs no setgid.
	if err := ensureDir(libvirtImagesParent, 0, 0, 0o755); err != nil {
		return nil, fmt.Errorf("failed to prepare %s: %w", libvirtImagesParent, err)
	}
	// Per-user root: owned uid:qemu-group, setgid 0750.
	if err := ensureDir(want, uid, gid, storageRootMode); err != nil {
		return nil, fmt.Errorf("failed to prepare %s: %w", want, err)
	}
	// The shared "instances"/"base" subdirs, under which the unprivileged
	// client creates per-instance leaves, MUST be provisioned here, as root:
	// see sharedStorageSubdirs for why an unprivileged chmod can never make
	// (or keep) them setgid.
	if err := ensureSharedSubdirs(want, uid, gid); err != nil {
		return nil, err
	}

	logging.Audit("storage root ensured", "path", want, "uid", uid, "group", groupName, "gid", gid)
	return &rpc.Empty{}, nil
}

// ensureCallerOwnedStorageRoot handles EnsureStorageRoot for a user-configured
// storage root: it group-shares a directory the caller ALREADY OWNS with the
// QEMU runtime group. This grants the caller nothing it could not do itself if
// it were a group member — files created beneath inherit the group but never
// setgid (the kernel strips S_ISGID from a non-member's files), the owner is
// never changed, and QEMU only reads disks the caller names in its own domain.
func (s *EgressServer) ensureCallerOwnedStorageRoot(req *rpc.EnsureStorageRootReq) (*rpc.Empty, error) {
	uid, path := s.allowedUID, req.GetPath()
	gid, groupName, err := resolveQEMUGroupGID()
	if err != nil {
		return nil, err
	}
	if err := ensureCallerOwnedRoot(path, uid, gid); err != nil {
		return nil, err
	}
	if err := checkTraversable(filepath.Dir(path), gid, groupName); err != nil {
		return nil, err
	}
	logging.Audit("storage root ensured", "path", path, "uid", uid, "group", groupName, "gid", gid, "mode", "caller-owned")
	return &rpc.Empty{}, nil
}

// ensureCallerOwnedRoot converges a caller-owned directory to the storage-root
// group and mode, and provisions its sharedStorageSubdirs. Every mutation goes
// through an fd opened by openDirNoFollow and is preceded by an ownership check
// on that same fd, so the inode acted on is always one the caller owns:
// swapping a symlink anywhere in the path gains nothing. Subdirs are resolved
// relative to the root's fd, never by re-walking the path. The owner is never
// changed, except to hand the caller a subdir the helper itself just created.
func ensureCallerOwnedRoot(path string, uid, gid int) error {
	root, err := openDirNoFollow(unix.AT_FDCWD, path)
	if err != nil {
		return err
	}
	defer root.Close()
	st, err := requireOwnedBy(root, uid, false)
	if err != nil {
		return err
	}
	if err := requireDedicatedDir(root, st, gid); err != nil {
		return err
	}
	if err := convergeDir(root, -1, gid, storageRootMode); err != nil {
		return err
	}

	for _, sub := range sharedStorageSubdirs {
		if err := ensureCallerOwnedSubdir(root, sub, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// ensureSharedSubdirs provisions sharedStorageSubdirs under the per-user
// default root. The root lies under the root-owned shared parent, but it is
// caller-owned and caller-writable, so its entries are caller-controlled: a
// caller could rename a directory owned by someone else into place as
// "instances" or "base". Each subdir is therefore resolved relative to the
// root's fd (never by re-walking the path) and must already be owned by the
// caller — or have just been created by the helper — before root chowns or
// chmods it (see ensureCallerOwnedSubdir). Without that check root would hand
// the foreign directory to the caller.
func ensureSharedSubdirs(root string, uid, gid int) error {
	dir, err := openDirNoFollow(unix.AT_FDCWD, root)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, sub := range sharedStorageSubdirs {
		if err := ensureCallerOwnedSubdir(dir, sub, uid, gid); err != nil {
			return fmt.Errorf("failed to prepare %s: %w", filepath.Join(root, sub), err)
		}
	}
	return nil
}

// ensureCallerOwnedSubdir creates (if absent) and converges the shared subdir
// name directly under the already-verified root fd.
func ensureCallerOwnedSubdir(root *os.File, name string, uid, gid int) error {
	created := true
	if err := unix.Mkdirat(int(root.Fd()), name, uint32(storageRootMode.Perm())); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("failed to create %s: %w", filepath.Join(root.Name(), name), err)
		}
		created = false
	}
	dir, err := openDirNoFollow(int(root.Fd()), name)
	if err != nil {
		return err
	}
	defer dir.Close()
	st, err := requireOwnedBy(dir, uid, created)
	if err != nil {
		return err
	}
	owner := -1
	if int(st.Uid) != uid { // root-owned: the helper just created it
		owner = uid
	}
	return convergeDir(dir, owner, gid, storageRootMode)
}

// requireOwnedBy fstats dir and requires it to be owned by uid — or, when
// allowRoot is set (a directory the helper itself just created), by root.
func requireOwnedBy(dir *os.File, uid int, allowRoot bool) (*unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", dir.Name(), err)
	}
	if int(st.Uid) != uid && (!allowRoot || st.Uid != 0) {
		return nil, fmt.Errorf("storage directory %s is owned by uid %d, not the caller (uid %d); refusing to share it", dir.Name(), st.Uid, uid)
	}
	return &st, nil
}

// requireDedicatedDir refuses to convert a directory that is already in use
// for something else (e.g. a storage_dir pointed at $HOME or ~/.ssh), since the
// root is re-grouped and narrowed to 2750. A directory qualifies if it is
// already a storage root (setgid, QEMU group) or holds nothing but the shared
// storage subdirs. Call it only after requireOwnedBy, so the helper never lists
// (and so never discloses entries of) a directory the caller does not own.
func requireDedicatedDir(dir *os.File, st *unix.Stat_t, gid int) error {
	if int(st.Gid) == gid && st.Mode&unix.S_ISGID != 0 {
		return nil
	}
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("failed to list %s: %w", dir.Name(), err)
	}
	for _, name := range names {
		if !slices.Contains(sharedStorageSubdirs, name) {
			return fmt.Errorf("storage directory %s is not empty (contains %q); use a new, dedicated directory for storage_dir", dir.Name(), name)
		}
	}
	return nil
}

// checkTraversable verifies the QEMU process can reach a storage root below
// dir: every directory from dir up to "/" must grant search (x) to others, or
// to the QEMU group when it is the directory's group. A directory carrying a
// POSIX ACL is accepted as-is, since its mode bits alone can't tell. This is a
// usability check, not a security boundary — it turns an opaque "Cannot access
// storage file" at `virsh start` into an actionable error at create time.
func checkTraversable(dir string, gid int, groupName string) error {
	for {
		var st unix.Stat_t
		if err := unix.Stat(dir, &st); err != nil {
			return fmt.Errorf("failed to stat %s: %w", dir, err)
		}
		ok := st.Mode&unix.S_IXOTH != 0 || (int(st.Gid) == gid && st.Mode&unix.S_IXGRP != 0)
		if !ok {
			if n, err := unix.Getxattr(dir, "system.posix_acl_access", nil); err == nil && n > 0 {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("the QEMU process (group %s) cannot traverse %s (mode %04o); grant search permission, e.g. `chmod o+x %s`", groupName, dir, st.Mode&0o7777, dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// sharedStorageSubdirs are the two subdirectories the unprivileged client
// creates directly under the per-user storage root (see
// config.GetPathsWithStorage's diskDir/BaseImages in internal/config/config.go:
// "<storage root>/instances/<name>" and "<storage root>/base" — kept in sync
// here for the same reason libvirtImagesParent is). EnsureStorageRoot
// provisions THESE too (not just the root itself) because they must be setgid:
// an unprivileged chmod requesting S_ISGID is silently ignored by the kernel
// whenever the calling process is not a member of the target group (see
// chmod(2)) — true even when the bit is already correctly set and the chmod
// is a no-op "reassert". The calling user is never a member of the QEMU
// group, so ANY unprivileged chmod touching these dirs' setgid bit would
// corrupt it; provisioning them here, as root, is the only way they can ever
// be setgid. Once setgid+group is correct here, every leaf the unprivileged
// client creates underneath (e.g. "instances/<name>") inherits both
// automatically at mkdir time — no further chmod is needed or safe.
var sharedStorageSubdirs = []string{"instances", "base"}

// ensureDir creates dir with the given owner and mode if absent, and converges an
// existing dir to them (idempotent). It is TOCTOU/symlink-safe: after Mkdir it
// opens the entry with O_NOFOLLOW|O_DIRECTORY (so a symlink planted at path is
// refused, not followed) and applies chown/chmod through the resulting fd
// (Fchown/Fchmod) — the mutations land on the opened directory, never on a target
// a swapped-in symlink might point at. This matters because the helper runs as
// root: chmod/chown by path would follow a symlink an unprivileged user could
// plant under the shared parent. Chmod is applied AFTER chown because Mkdir's
// mode is masked by umask (which can strip setgid) and chown clears setgid on
// some systems — so the explicit mode (including setgid) is set last.
func ensureDir(path string, uid, gid int, mode os.FileMode) error {
	if err := os.Mkdir(path, mode.Perm()); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	f, err := openDirNoFollow(unix.AT_FDCWD, path)
	if err != nil {
		return err
	}
	defer f.Close()
	return convergeDir(f, uid, gid, mode)
}

// openDirNoFollow opens name (relative to dirfd, or absolute with
// unix.AT_FDCWD) as a directory. O_NOFOLLOW: fail (ELOOP) if it is a symlink.
// O_DIRECTORY: fail (ENOTDIR) if it is not a directory. Either way a
// non-directory/symlink planted there is refused rather than operated on.
func openDirNoFollow(dirfd int, name string) (*os.File, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s safely: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// convergeDir applies owner (uid -1 leaves it unchanged), group and mode
// through the open fd. Chmod comes after chown so the explicit mode (including
// setgid) is set last — see ensureDir.
func convergeDir(f *os.File, uid, gid int, mode os.FileMode) error {
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}

// resolveQEMUGroupGID resolves the group the QEMU process runs as, returning its
// gid and name. Preference order: (1) the uncommented `group = "..."` in
// qemu.conf, (2) the QEMU runtime user's own primary group (what libvirtd uses by
// default — this matches the observed runtime gid), (3) a known group name.
func resolveQEMUGroupGID() (int, string, error) {
	// (1) qemu.conf group.
	if name := valueFromQemuConf(qemuConfPath, "group"); name != "" {
		if gid, ok := lookupGID(name); ok {
			return gid, name, nil
		}
	}
	// (2) primary group of the resolved QEMU user.
	confUser := valueFromQemuConf(qemuConfPath, "user")
	for _, name := range append([]string{confUser}, knownQEMUUsers...) {
		if name == "" {
			continue
		}
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		if gid, err := strconv.Atoi(u.Gid); err == nil {
			if g, err := user.LookupGroupId(u.Gid); err == nil {
				return gid, g.Name, nil
			}
			return gid, u.Gid, nil
		}
	}
	// (3) known group names (shared with the helper's group-membership check).
	for _, name := range qemuDiskGroups {
		if gid, ok := lookupGID(name); ok {
			// kvm is a broad system group (many unrelated devices/users belong to
			// it); resolving via it means the storage tree is readable AND the
			// writable disk is WRITABLE by everyone in kvm, not just the QEMU
			// process (see diskFileMode in internal/backend/libvirt/disk.go: the
			// disk is 0660, group-read+write, not just group-read). Warn/audit so
			// the operator can pin the exact group. The narrower libvirt-qemu/qemu
			// names are fine.
			if name == "kvm" {
				logging.Warn("resolved QEMU runtime group via the broad 'kvm' fallback; the storage tree (including each instance's writable disk) will be group-readable AND group-writable by all kvm members. Set `group = \"...\"` in /etc/libvirt/qemu.conf to pin the exact QEMU group.", "group", name, "gid", gid)
			}
			return gid, name, nil
		}
	}
	return 0, "", errors.New("could not determine the QEMU runtime group (looked for a qemu.conf `group=`, the libvirt-qemu/qemu user's group, and libvirt-qemu/qemu/kvm); set `group = \"...\"` in /etc/libvirt/qemu.conf")
}

// lookupGID resolves a group name to its numeric gid.
func lookupGID(name string) (int, bool) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, false
	}
	return gid, true
}

// valueFromQemuConf returns the value of an uncommented `<key> = "..."` line in
// qemu.conf, or "" if absent/unreadable.
func valueFromQemuConf(path, key string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		return strings.Trim(strings.TrimSpace(v), `"`)
	}
	return ""
}
