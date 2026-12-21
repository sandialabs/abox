//go:build linux

package libvirt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/backend/mock"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/images"
	"github.com/sandialabs/abox/internal/qemuimg"
)

// diskPaths builds config.Paths rooted under a temp storage dir, with
// XDG_DATA_HOME pointed at the temp tree so user-cache paths resolve there too.
func diskPaths(t *testing.T) *config.Paths {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	p, err := config.GetPathsWithStorage("dev", filepath.Join(tmp, "storage"))
	if err != nil {
		t.Fatalf("GetPathsWithStorage: %v", err)
	}
	return p
}

// TestPrepareDirInheritsSetgidFromParent verifies prepareDir's leaf dir
// inherits setgid from an already-setgid parent (the shared "instances"/"base"
// dir, which the privileged helper provisions — see sharedStorageSubdirs in
// internal/privilege/storage_linux.go) purely via kernel inheritance at mkdir
// time, with prepareDir itself never chmod'ing the leaf.
func TestPrepareDirInheritsSetgidFromParent(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "instances")
	leaf := filepath.Join(parent, "dev")

	// Simulate the privileged helper having already made "instances" setgid.
	if err := os.Mkdir(parent, storageDirMode.Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, storageDirMode); err != nil {
		t.Fatal(err)
	}

	if err := prepareDir(leaf); err != nil {
		t.Fatalf("prepareDir: %v", err)
	}
	info, err := os.Stat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetgid == 0 {
		t.Error("leaf did not inherit setgid from its setgid parent")
	}
}

// TestPrepareDirIgnoresUmask verifies prepareDir's leaf dir lands at exactly
// storageDirMode.Perm() even under a restrictive ambient umask. prepareDir
// never chmods (see its doc comment for why), so if it did not also neutralize
// the umask, a restrictive umask (e.g. 0o077, common on hardened hosts) would
// silently strip the group r-x the QEMU process needs to traverse/read the dir,
// with no safe way to add it back afterward.
func TestPrepareDirIgnoresUmask(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "instances")
	leaf := filepath.Join(parent, "dev")
	if err := os.Mkdir(parent, storageDirMode.Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, storageDirMode); err != nil {
		t.Fatal(err)
	}

	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	if err := prepareDir(leaf); err != nil {
		t.Fatalf("prepareDir: %v", err)
	}
	info, err := os.Stat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != storageDirMode.Perm() {
		t.Errorf("leaf mode = %o, want %o (umask must not affect it)", info.Mode().Perm(), storageDirMode.Perm())
	}
}

// TestPrepareDirNeverChmodsExistingDir verifies prepareDir does not touch the
// mode of a dir that already exists — critical because an unprivileged,
// non-group-member chmod reasserting S_ISGID would silently CLEAR it (see
// chmod(2) and prepareDir's doc comment), corrupting group inheritance for
// every file subsequently created inside. os.MkdirAll (which prepareDir
// delegates to) is a no-op on an existing dir, so this also pins that
// contract against a future accidental chmod being reintroduced.
func TestPrepareDirNeverChmodsExistingDir(t *testing.T) {
	dir := t.TempDir()
	leaf := filepath.Join(dir, "leaf")
	// Deliberately setgid + a mode prepareDir's old chmod would have changed.
	if err := os.Mkdir(leaf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(leaf, os.ModeSetgid|0o700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(leaf)
	if err != nil {
		t.Fatal(err)
	}

	if err := prepareDir(leaf); err != nil {
		t.Fatalf("prepareDir: %v", err)
	}
	after, err := os.Stat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() {
		t.Errorf("prepareDir changed mode of existing dir: %v -> %v", before.Mode(), after.Mode())
	}
}

// stubQemuImg replaces the qemu-img command builder so no real qemu-img runs.
// infoJSON is emitted as stdout for `qemu-img info ...` (consumed by BackingFile
// / Format); every other subcommand succeeds silently. It records the argv of
// each invocation into *calls.
func stubQemuImg(t *testing.T, infoJSON string, calls *[][]string) {
	t.Helper()
	restore := qemuimg.SetRunCmdForTest(func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if calls != nil {
			*calls = append(*calls, append([]string{name}, args...))
		}
		if len(args) > 0 && args[0] == "info" {
			// Emit the canned JSON on stdout so .Output() returns it.
			return exec.CommandContext(ctx, "printf", "%s", infoJSON)
		}
		if len(args) > 0 && args[0] == "convert" {
			// Simulate qemu-img writing the converted output (last positional) so the
			// caller's subsequent chmod of the instance disk succeeds.
			if dst := args[len(args)-1]; dst != "" {
				_ = os.WriteFile(dst, []byte("converted"), 0o600)
			}
			return exec.CommandContext(ctx, "true")
		}
		// create/rebase etc.: a harmless success.
		return exec.CommandContext(ctx, "true")
	})
	t.Cleanup(restore)
}

func TestDiskImportRejectsBackingFile(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(filepath.Dir(paths.Disk), 0o700); err != nil {
		t.Fatal(err)
	}
	// A source whose qemu-img info reports a non-empty backing-filename.
	src := filepath.Join(t.TempDir(), "child.qcow2")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubQemuImg(t, `{"format":"qcow2","backing-filename":"/evil/parent.qcow2"}`, nil)

	m := &DiskManager{}
	err := m.Import(context.Background(), src, fullInstance(), paths, false)
	if err == nil {
		t.Fatal("Import must reject a non-snapshot source that carries a backing file")
	}
	if !strings.Contains(err.Error(), "backing file") {
		t.Errorf("error = %q, want backing-file rejection", err)
	}
	// The source must NOT have been copied into the instance disk.
	if _, statErr := os.Stat(paths.Disk); !os.IsNotExist(statErr) {
		t.Errorf("rejected import should not create the instance disk")
	}
}

func TestDiskImportAcceptsSelfContained(t *testing.T) {
	paths := diskPaths(t)
	src := filepath.Join(t.TempDir(), "flat.qcow2")
	if err := os.WriteFile(src, []byte("self-contained-image-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Empty backing-filename => self-contained => accepted.
	var calls [][]string
	stubQemuImg(t, `{"format":"qcow2","backing-filename":""}`, &calls)

	m := &DiskManager{}
	if err := m.Import(context.Background(), src, fullInstance(), paths, false); err != nil {
		t.Fatalf("Import of a self-contained image should succeed: %v", err)
	}
	// A non-snapshot import must FLATTEN via qemu-img convert (not a verbatim copy),
	// so the stored disk provably carries no backing/data-file pointer. Assert a
	// convert from src to the instance disk was issued.
	var sawConvert bool
	for _, c := range calls {
		if len(c) > 1 && c[1] == "convert" {
			sawConvert = true
			joined := strings.Join(c, " ")
			if !strings.Contains(joined, src) || !strings.Contains(joined, paths.Disk) {
				t.Errorf("convert did not go from src %q to disk %q: %v", src, paths.Disk, c)
			}
		}
	}
	if !sawConvert {
		t.Errorf("non-snapshot import should convert (flatten); calls=%v", calls)
	}
	// The instance disk exists and carries the restrictive mode: group-read+write
	// so the QEMU process (inheriting the setgid storage-root group) can reach the
	// CoW layer even before dynamic ownership chowns it at boot; nothing for others.
	info, err := os.Stat(paths.Disk)
	if err != nil {
		t.Fatalf("instance disk not created: %v", err)
	}
	if info.Mode().Perm() != diskFileMode {
		t.Errorf("disk perms = %o, want %o", info.Mode().Perm(), diskFileMode)
	}
}

func TestDiskImportSnapshotToleratesBackingAndRebases(t *testing.T) {
	paths := diskPaths(t)
	// Pre-create the local base image so GrantInstanceAccess has a real file to
	// operate on (its ACL grant is best-effort but the path must exist).
	if err := os.MkdirAll(paths.BaseImages, 0o700); err != nil {
		t.Fatal(err)
	}
	baseImg := filepath.Join(paths.BaseImages, fullInstance().Base+".qcow2")
	if err := os.WriteFile(baseImg, []byte("base"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := filepath.Join(t.TempDir(), "snap.qcow2")
	if err := os.WriteFile(src, []byte("snapshot-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls [][]string
	// A snapshot import legitimately carries a backing-file pointer: the guard runs
	// (it inspects the source) but TOLERATES the backing file, then rebases onto the
	// local base.
	stubQemuImg(t, `{"format":"qcow2","backing-filename":"/some/other.qcow2"}`, &calls)

	m := &DiskManager{}
	if err := m.Import(context.Background(), src, fullInstance(), paths, true); err != nil {
		t.Fatalf("snapshot Import: %v", err)
	}
	// A rebase must have been issued targeting the local base image.
	var sawRebase bool
	for _, c := range calls {
		if len(c) > 1 && c[1] == "rebase" {
			sawRebase = true
			joined := strings.Join(c, " ")
			if !strings.Contains(joined, baseImg) {
				t.Errorf("rebase did not target the local base %q: %v", baseImg, c)
			}
		}
	}
	if !sawRebase {
		t.Errorf("snapshot Import should rebase onto the local base; calls=%v", calls)
	}
}

// TestDiskImportSnapshotRejectsDataFile is the G1 regression: even in snapshot mode
// (where a backing file is tolerated) a qcow2 external data-file pointer must be
// rejected — rebase (-u) only rewrites the backing pointer, not a data-file, so a
// data-file would otherwise survive into the booted disk. manifest.Snapshot is
// attacker-controlled, so this path must not be a bypass.
func TestDiskImportSnapshotRejectsDataFile(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.BaseImages, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "snap.qcow2")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubQemuImg(t, `{"format":"qcow2","format-specific":{"data":{"data-file":"/etc/shadow"}}}`, nil)

	m := &DiskManager{}
	err := m.Import(context.Background(), src, fullInstance(), paths, true)
	if err == nil {
		t.Fatal("snapshot Import must reject a source carrying an external data file")
	}
	if !strings.Contains(err.Error(), "data file") {
		t.Errorf("error = %q, want external-data-file rejection", err)
	}
	if _, statErr := os.Stat(paths.Disk); !os.IsNotExist(statErr) {
		t.Errorf("rejected import should not create the instance disk")
	}
}

func TestDiskImportInspectFailurePropagates(t *testing.T) {
	paths := diskPaths(t)
	src := filepath.Join(t.TempDir(), "src.qcow2")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// info emits non-JSON -> BackingFile parse error -> Import must fail closed.
	stubQemuImg(t, "not json", nil)
	m := &DiskManager{}
	if err := m.Import(context.Background(), src, fullInstance(), paths, false); err == nil {
		t.Fatal("Import should fail when the source cannot be inspected")
	}
}

func TestDiskCreateIssuesOverlayAndSetsPerms(t *testing.T) {
	paths := diskPaths(t)
	// Base image must exist (LockBaseImage + qemuimg.Create expect the path).
	if err := os.MkdirAll(paths.BaseImages, 0o700); err != nil {
		t.Fatal(err)
	}
	baseImg := filepath.Join(paths.BaseImages, fullInstance().Base+".qcow2")
	if err := os.WriteFile(baseImg, []byte("base"), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls [][]string
	// Overlay creation is stubbed to `true`; the manager then chmods the disk it
	// expects qemu-img to have created, so create it here to model qemu-img's side
	// effect. The stub for "create" is a no-op, so pre-create the output file.
	restore := qemuimg.SetRunCmdForTest(func(ctx context.Context, name string, args ...string) *exec.Cmd {
		calls = append(calls, append([]string{name}, args...))
		if len(args) > 0 && args[0] == "create" {
			// Simulate qemu-img writing the overlay so PrepareForQEMU can chmod it.
			_ = os.WriteFile(paths.Disk, []byte("overlay"), 0o600)
		}
		return exec.CommandContext(ctx, "true")
	})
	t.Cleanup(restore)

	m := &DiskManager{}
	if err := m.Create(context.Background(), fullInstance(), paths); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// A qemu-img create overlay must reference the base image (backing file) and
	// the instance disk output.
	var sawCreate bool
	for _, c := range calls {
		if len(c) > 1 && c[1] == "create" {
			sawCreate = true
			joined := strings.Join(c, " ")
			if !strings.Contains(joined, baseImg) {
				t.Errorf("create overlay missing base image %q: %v", baseImg, c)
			}
			if !strings.Contains(joined, paths.Disk) {
				t.Errorf("create overlay missing output disk %q: %v", paths.Disk, c)
			}
		}
	}
	if !sawCreate {
		t.Errorf("Create did not issue a qemu-img create; calls=%v", calls)
	}
}

func TestDiskDeleteRemovesDiskDir(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.DiskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Disk, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &DiskManager{}
	if err := m.Delete(context.Background(), paths); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := os.Stat(paths.DiskDir); !os.IsNotExist(err) {
		t.Errorf("Delete should remove the disk dir, still present: %v", err)
	}
}

func TestDiskEnsureBaseImageMissingHints(t *testing.T) {
	paths := diskPaths(t)
	m := &DiskManager{}
	err := m.EnsureBaseImage(context.Background(), fullInstance(), paths)
	if err == nil {
		t.Fatal("EnsureBaseImage should error when neither store nor cache has the base")
	}
	if !strings.Contains(err.Error(), "base image not found") {
		t.Errorf("error = %q, want base-image-not-found", err)
	}
}

func TestDiskEnsureBaseImageCopiesFromUserCache(t *testing.T) {
	paths := diskPaths(t)
	// Put the base only in the user cache; the backend store is empty.
	if err := os.MkdirAll(paths.UserBaseImages, 0o700); err != nil {
		t.Fatal(err)
	}
	userBase := filepath.Join(paths.UserBaseImages, fullInstance().Base+".qcow2")
	const marker = "base-image-bytes"
	if err := os.WriteFile(userBase, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}

	m := &DiskManager{}
	if err := m.EnsureBaseImage(context.Background(), fullInstance(), paths); err != nil {
		t.Fatalf("EnsureBaseImage: %v", err)
	}
	stored := filepath.Join(paths.BaseImages, fullInstance().Base+".qcow2")
	got, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("base not copied to store: %v", err)
	}
	if string(got) != marker {
		t.Errorf("stored base content = %q, want %q", got, marker)
	}
}

// TestDiskEnsureBaseImageRepairsUnreadableMode covers the self-heal path: a
// stored base that the caller owns but that is not owner-readable (e.g. left
// 0o000/0o200 by an older version) must have its mode repaired so the base lock
// (images.LockBaseImage's os.Open) and QEMU can open it. The old fast path only
// re-asserted the ACL and never chmod'd, so such a file stayed unreadable.
func TestDiskEnsureBaseImageRepairsUnreadableMode(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.BaseImages, 0o700); err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(paths.BaseImages, fullInstance().Base+".qcow2")
	if err := os.WriteFile(stored, []byte("base"), 0o000); err != nil {
		t.Fatal(err)
	}
	// Owner cannot even open it for reading in this state.
	if f, err := os.Open(stored); err == nil {
		f.Close()
		t.Skip("filesystem ignores the 0o000 mode (e.g. running as root); cannot exercise repair")
	}

	m := &DiskManager{}
	if err := m.EnsureBaseImage(context.Background(), fullInstance(), paths); err != nil {
		t.Fatalf("EnsureBaseImage: %v", err)
	}
	info, err := os.Stat(stored)
	if err != nil {
		t.Fatalf("stat stored base: %v", err)
	}
	if info.Mode().Perm() != roFileMode {
		t.Errorf("stored base mode = %o, want %o (owner-readable, group-readable)", info.Mode().Perm(), roFileMode)
	}
	if f, err := os.Open(stored); err != nil {
		t.Errorf("stored base still not owner-readable after repair: %v", err)
	} else {
		f.Close()
	}
}

func TestDiskExportSnapshotCopiesRaw(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.DiskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const marker = "cow-layer-bytes"
	if err := os.WriteFile(paths.Disk, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "export.qcow2")

	m := &DiskManager{}
	// snapshot=true copies the raw CoW layer verbatim (no qemu-img).
	if err := m.Export(context.Background(), dst, paths, true); err != nil {
		t.Fatalf("Export(snapshot): %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("export not written: %v", err)
	}
	if string(got) != marker {
		t.Errorf("snapshot export = %q, want verbatim copy %q", got, marker)
	}
}

// TestEnsureAccessReassertsModesForOwnedFiles covers the every-boot path: for an
// instance whose disk/base/ISO are all still owned by the caller, EnsureAccess
// re-applies the group-readable FILE modes and returns no error. This is the
// normal-restart case; the not-owned skip (a readonly source libvirt chowned to
// the QEMU user at a prior boot) cannot be exercised without root and is
// covered by the e2e up-restarts case instead. EnsureAccess deliberately never
// chmods paths.DiskDir itself (see its doc comment) — that is NOT covered here.
func TestEnsureAccessReassertsModesForOwnedFiles(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.DiskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.BaseImages, 0o700); err != nil {
		t.Fatal(err)
	}
	baseImg := filepath.Join(paths.BaseImages, fullInstance().Base+".qcow2")
	// Seed each file with a deliberately wrong (owner-only) mode so a successful
	// re-assert is observable.
	for _, p := range []string{paths.Disk, baseImg, paths.CloudInitISO} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	m := &DiskManager{} // nil storageProvider => ensureStorageRoot is a no-op
	if err := m.EnsureAccess(context.Background(), fullInstance(), paths); err != nil {
		t.Fatalf("EnsureAccess: %v", err)
	}

	for _, tc := range []struct {
		path string
		want os.FileMode
	}{
		{paths.Disk, diskFileMode},
		{baseImg, roFileMode},
		{paths.CloudInitISO, roFileMode},
	} {
		info, err := os.Stat(tc.path)
		if err != nil {
			t.Fatalf("stat %s: %v", tc.path, err)
		}
		if info.Mode().Perm() != tc.want {
			t.Errorf("%s mode = %o, want %o", tc.path, info.Mode().Perm(), tc.want)
		}
	}
}

// TestEnsureAccessNeverChmodsDiskDir verifies EnsureAccess does not touch
// paths.DiskDir's mode at all: an unprivileged, non-group-member chmod
// reasserting S_ISGID would silently clear it (see chmod(2) and prepareDir's
// doc comment), corrupting group inheritance for every file created in that
// dir afterward. This pins that contract against a future regression.
func TestEnsureAccessNeverChmodsDiskDir(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.DiskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Deliberately setgid with a mode distinct from storageDirMode, so any
	// chmod by EnsureAccess (reasserting storageDirMode) would be observable.
	if err := os.Chmod(paths.DiskDir, os.ModeSetgid|0o700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(paths.DiskDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Disk, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := &DiskManager{}
	if err := m.EnsureAccess(context.Background(), fullInstance(), paths); err != nil {
		t.Fatalf("EnsureAccess: %v", err)
	}

	after, err := os.Stat(paths.DiskDir)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() {
		t.Errorf("EnsureAccess changed DiskDir mode: %v -> %v", before.Mode(), after.Mode())
	}
}

// TestEnsureAccessSkipsMissingBaseAndISO verifies EnsureAccess does not error
// when the base image and ISO are absent (only the disk is present): both are
// stat-gated before chmod.
func TestEnsureAccessSkipsMissingBaseAndISO(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.DiskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Disk, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &DiskManager{}
	if err := m.EnsureAccess(context.Background(), fullInstance(), paths); err != nil {
		t.Fatalf("EnsureAccess with missing base/ISO should succeed: %v", err)
	}
}

// TestChmodIfOwnedAppliesToOwnedFile: a file the caller owns is chmod'd.
func TestChmodIfOwnedAppliesToOwnedFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "owned")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chmodIfOwned(f, roFileMode); err != nil {
		t.Fatalf("chmodIfOwned: %v", err)
	}
	info, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != roFileMode {
		t.Errorf("mode = %o, want %o", info.Mode().Perm(), roFileMode)
	}
}

// TestChmodIfOwnedRefusesSymlink: a symlink at the path is refused (fail closed)
// and its target's mode is left untouched.
func TestChmodIfOwnedRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := chmodIfOwned(link, roFileMode); err == nil {
		t.Fatal("chmodIfOwned must refuse a symlink")
	}
	// The target must not have been chmod'd through the link.
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("target mode changed through symlink: got %o, want 0600", info.Mode().Perm())
	}
}

func TestDiskExportFlattenInvokesConvert(t *testing.T) {
	paths := diskPaths(t)
	if err := os.MkdirAll(paths.DiskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Disk, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "flat.qcow2")

	var calls [][]string
	stubQemuImg(t, "", &calls)

	m := &DiskManager{}
	// snapshot=false flattens via qemu-img convert (compressed).
	if err := m.Export(context.Background(), dst, paths, false); err != nil {
		t.Fatalf("Export(flatten): %v", err)
	}
	var sawConvert bool
	for _, c := range calls {
		if len(c) > 1 && c[1] == "convert" {
			sawConvert = true
			joined := strings.Join(c, " ")
			if !strings.Contains(joined, paths.Disk) || !strings.Contains(joined, dst) {
				t.Errorf("convert missing src/dst: %v", c)
			}
			if !strings.Contains(joined, "-c") {
				t.Errorf("flatten export should compress (-c): %v", c)
			}
		}
	}
	if !sawConvert {
		t.Errorf("flatten Export should invoke qemu-img convert; calls=%v", calls)
	}
}

// TestEnsureStorageRootUsesInstanceStorageDir verifies the helper is asked to
// provision the instance's own persisted storage_dir (so changing the global
// setting never strands an existing instance), that a custom root is created
// as the calling user first, and that an unset storage_dir falls back to the
// default per-user root.
func TestEnsureStorageRootUsesInstanceStorageDir(t *testing.T) {
	rec := &mock.StorageEnforcer{}
	m := &DiskManager{storageProvider: func() (backend.StorageEnforcer, error) { return rec, nil }}

	custom := filepath.Join(t.TempDir(), "abox")
	if err := m.ensureStorageRoot(context.Background(), &config.Instance{StorageDir: custom}); err != nil {
		t.Fatalf("ensureStorageRoot(custom): %v", err)
	}
	if info, err := os.Stat(custom); err != nil || !info.IsDir() {
		t.Errorf("custom root not created as the caller: %v", err)
	}
	if err := m.ensureStorageRoot(context.Background(), &config.Instance{}); err != nil {
		t.Fatalf("ensureStorageRoot(default): %v", err)
	}

	want := []mock.StorageEnforcerCall{{Path: custom}, {Path: config.LibvirtStorageDir()}}
	if !slices.Equal(rec.Calls, want) {
		t.Errorf("EnsureStorageRoot calls = %+v, want %+v", rec.Calls, want)
	}
}

// TestEnsureStorageRootRequiresExistingParent verifies a custom root whose
// parent is missing is refused before the helper is asked, rather than created
// with MkdirAll: abox-created 0750 parents would fail the helper's traversal
// check, so the parent is left for the user to create with suitable modes.
func TestEnsureStorageRootRequiresExistingParent(t *testing.T) {
	rec := &mock.StorageEnforcer{}
	m := &DiskManager{storageProvider: func() (backend.StorageEnforcer, error) { return rec, nil }}

	parent := filepath.Join(t.TempDir(), "scratch")
	custom := filepath.Join(parent, "abox")
	err := m.ensureStorageRoot(context.Background(), &config.Instance{StorageDir: custom})
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("ensureStorageRoot(missing parent) error = %v, want parent-does-not-exist error", err)
	}
	if _, err := os.Stat(parent); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("parent %s was created (stat err = %v); it must be left to the user", parent, err)
	}
	if len(rec.Calls) != 0 {
		t.Errorf("EnsureStorageRoot called despite missing parent: %+v", rec.Calls)
	}

	// An already-existing root is accepted as-is.
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(custom, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := m.ensureStorageRoot(context.Background(), &config.Instance{StorageDir: custom}); err != nil {
		t.Fatalf("ensureStorageRoot(existing root): %v", err)
	}
}

// unreadableBase sets up a stored base the caller cannot read (as after a VM
// run under libvirt's dynamic ownership) and a copy in the user cache.
func unreadableBase(t *testing.T, storedContent, cachedContent string) (*config.Paths, string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root can read any file")
	}
	paths := diskPaths(t)
	for _, d := range []string{paths.BaseImages, paths.UserBaseImages} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	name := fullInstance().Base + ".qcow2"
	stored := filepath.Join(paths.BaseImages, name)
	if err := os.WriteFile(stored, []byte(storedContent), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.UserBaseImages, name), []byte(cachedContent), 0o600); err != nil {
		t.Fatal(err)
	}
	return paths, stored
}

func TestRepairUnreadableBase_ReplacesFromCache(t *testing.T) {
	paths, stored := unreadableBase(t, "base-image-bytes", "base-image-bytes")
	if err := repairUnreadableBase(stored, paths); err != nil {
		t.Fatalf("repairUnreadableBase: %v", err)
	}
	got, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("base still unreadable: %v", err)
	}
	if string(got) != "base-image-bytes" {
		t.Errorf("stored base content = %q", got)
	}
	if info, _ := os.Stat(stored); info.Mode().Perm() != roFileMode {
		t.Errorf("stored base mode = %v, want %v", info.Mode().Perm(), os.FileMode(roFileMode))
	}
}

// The repair leaves a digest record, so the next replacement is decided by
// content rather than size.
func TestRepairUnreadableBase_RecordsDigest(t *testing.T) {
	paths, stored := unreadableBase(t, "base-image-bytes", "base-image-bytes")
	if err := repairUnreadableBase(stored, paths); err != nil {
		t.Fatalf("repairUnreadableBase: %v", err)
	}
	sum := sha256.Sum256([]byte("base-image-bytes"))
	if got, ok := images.ReadDigestRecord(stored); !ok || got != hex.EncodeToString(sum[:]) {
		t.Errorf("digest record = %q, %v; want the image's SHA-256", got, ok)
	}
}

// A cached image of the same size but different content is a different image.
// With a record of what was stored, that is caught.
func TestRepairUnreadableBase_RefusesSameSizeDifferentContent(t *testing.T) {
	paths, stored := unreadableBase(t, "stored image v1", "cached image v2")
	// Record the stored image as it was when readable; chmod does not touch the
	// size or mtime the record is bound to.
	sum := sha256.Sum256([]byte("stored image v1"))
	if err := images.WriteDigestRecord(stored, hex.EncodeToString(sum[:]), mustStat(t, stored)); err != nil {
		t.Fatal(err)
	}
	err := repairUnreadableBase(stored, paths)
	if err == nil || !strings.Contains(err.Error(), "is not readable") {
		t.Fatalf("err = %v, want a not-readable error", err)
	}
	if _, rerr := os.ReadFile(stored); rerr == nil {
		t.Error("stored base was replaced by a different image of the same size")
	}
	if entries, _ := os.ReadDir(paths.BaseImages); len(entries) != 2 {
		t.Errorf("refused repair left files behind: %v", entries)
	}
}

// With a record, the same image is restored whatever else is true of the cache.
func TestInstallBase_ReplacesMatchingRecordedImage(t *testing.T) {
	paths, stored := unreadableBase(t, "the image", "the image")
	sum := sha256.Sum256([]byte("the image"))
	if err := images.WriteDigestRecord(stored, hex.EncodeToString(sum[:]), mustStat(t, stored)); err != nil {
		t.Fatal(err)
	}
	cached := filepath.Join(paths.UserBaseImages, filepath.Base(stored))
	if err := installBase(cached, stored); err != nil {
		t.Fatalf("installBase: %v", err)
	}
	if got, err := os.ReadFile(stored); err != nil || string(got) != "the image" {
		t.Errorf("stored base = %q, %v", got, err)
	}
	if _, ok := images.ReadDigestRecord(stored); !ok {
		t.Error("the record does not apply to the newly installed image")
	}
}

// A first install has nothing to compare with and records what it installed.
func TestInstallBase_FirstInstallRecords(t *testing.T) {
	paths, stored := unreadableBase(t, "x", "fresh image")
	if err := os.Remove(stored); err != nil {
		t.Fatal(err)
	}
	if err := installBase(filepath.Join(paths.UserBaseImages, filepath.Base(stored)), stored); err != nil {
		t.Fatalf("installBase: %v", err)
	}
	sum := sha256.Sum256([]byte("fresh image"))
	if got, ok := images.ReadDigestRecord(stored); !ok || got != hex.EncodeToString(sum[:]) {
		t.Errorf("digest record = %q, %v", got, ok)
	}
}

// A stored base the caller owns and can read gets a record the first time
// EnsureBaseImage sees it, so stores from before records existed gain one.
func TestRecordStoredBase(t *testing.T) {
	stored := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(stored, []byte("old store"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordStoredBase(stored)
	sum := sha256.Sum256([]byte("old store"))
	if got, ok := images.ReadDigestRecord(stored); !ok || got != hex.EncodeToString(sum[:]) {
		t.Errorf("digest record = %q, %v", got, ok)
	}
}

// Without a record, a cached image of a different size is a different image:
// swapping it in under existing disks would corrupt them.
func TestRepairUnreadableBase_RefusesDifferentCache(t *testing.T) {
	paths, stored := unreadableBase(t, "base-image-bytes", "a newer, different image")
	err := repairUnreadableBase(stored, paths)
	if err == nil || !strings.Contains(err.Error(), "is not readable") {
		t.Fatalf("err = %v, want a not-readable error", err)
	}
	if _, rerr := os.ReadFile(stored); rerr == nil {
		t.Error("stored base was replaced despite the size mismatch")
	}
}

func TestRepairUnreadableBase_LeavesOtherCasesAlone(t *testing.T) {
	paths, stored := unreadableBase(t, "x", "x")
	// Readable: nothing to do.
	if err := os.Chmod(stored, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := repairUnreadableBase(stored, paths); err != nil {
		t.Errorf("readable base: %v", err)
	}
	// A backing file outside the base store is not ours to replace.
	outside := filepath.Join(t.TempDir(), "elsewhere.qcow2")
	if err := os.WriteFile(outside, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := repairUnreadableBase(outside, paths); err != nil {
		t.Errorf("backing file outside the base store: %v", err)
	}
	if _, err := os.ReadFile(outside); err == nil {
		t.Error("a backing file outside the base store was modified")
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
