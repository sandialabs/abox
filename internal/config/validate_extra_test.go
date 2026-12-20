package config

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestValidateStorageDir(t *testing.T) {
	skipOnWindows(t)
	tests := []struct {
		name    string
		dir     string
		wantErr bool
	}{
		{"empty (default)", "", false},
		{"absolute clean", "/var/lib/libvirt/images/abox", false},
		{"user storage", "/home/user/.local/share/abox/disks", false},
		{"relative", "abox/disks", true},
		{"traversal", "/home/user/../../etc", true},
		{"trailing slash (benign)", "/var/lib/abox/", false},
		{"dot segment (benign)", "/var/lib/./abox", false},
		{"embedded traversal", "/var/lib/abox/../../etc", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateStorageDir(tt.dir); (err != nil) != tt.wantErr {
				t.Errorf("validateStorageDir(%q) error = %v, wantErr %v", tt.dir, err, tt.wantErr)
			}
		})
	}
}

func TestIsLegacyStorage(t *testing.T) {
	skipOnWindows(t)
	tests := []struct {
		name       string
		storageDir string
		disk       string
		want       bool
	}{
		{
			name:       "storage_dir is legacy root-owned dir",
			storageDir: LibvirtImagesDir,
			disk:       "/home/user/.local/share/abox/disks/instances/dev/disk.qcow2",
			want:       true,
		},
		{
			name:       "disk path under legacy dir",
			storageDir: "",
			disk:       LibvirtImagesDir + "/instances/dev/disk.qcow2",
			want:       true,
		},
		{
			name:       "user-owned storage and disk",
			storageDir: "/home/user/.local/share/abox/disks",
			disk:       "/home/user/.local/share/abox/disks/instances/dev/disk.qcow2",
			want:       false,
		},
		{
			name:       "empty storage and non-legacy disk",
			storageDir: "",
			disk:       "/srv/abox/disks/instances/dev/disk.qcow2",
			want:       false,
		},
		{
			// The current default: a per-user subdir LibvirtImagesDir/<uid>. It
			// shares the LibvirtImagesDir prefix but is explicitly NOT legacy.
			name:       "per-user storage_dir is not legacy",
			storageDir: LibvirtStorageDir(),
			disk:       filepath.Join(LibvirtStorageDir(), "instances", "dev", "disk.qcow2"),
			want:       false,
		},
		{
			// A user-configured storage_dir (global config) lives outside the
			// shared libvirt tree entirely.
			name:       "user-configured storage_dir is not legacy",
			storageDir: "/scratch/user/abox",
			disk:       "/scratch/user/abox/instances/dev/disk.qcow2",
			want:       false,
		},
		{
			// Another user's per-user root: an instance directory copied from
			// that user. Foreign, not legacy; "migrate or delete the disk"
			// advice would point at their files.
			name:       "another user's per-user storage is not legacy",
			storageDir: LibvirtImagesDir + "/4242",
			disk:       LibvirtImagesDir + "/4242/instances/dev/disk.qcow2",
			want:       false,
		},
		{
			name:       "disk under another user's per-user subtree is not legacy",
			storageDir: "",
			disk:       LibvirtImagesDir + "/4242/instances/dev/disk.qcow2",
			want:       false,
		},
		{
			// The legacy layout's own entries are never all-digit.
			name:       "legacy base dir is still legacy",
			storageDir: "",
			disk:       LibvirtImagesDir + "/base/x.qcow2",
			want:       true,
		},
		{
			// Disk under the per-user subtree (empty storage_dir) is also not legacy.
			name:       "disk under per-user subtree is not legacy",
			storageDir: "",
			disk:       filepath.Join(LibvirtStorageDir(), "instances", "dev", "disk.qcow2"),
			want:       false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instance{StorageDir: tt.storageDir}
			paths := &Paths{Disk: tt.disk}
			if got := IsLegacyStorage(inst, paths); got != tt.want {
				t.Errorf("IsLegacyStorage() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestLibvirtStorageDir verifies the per-user root shape:
// <LibvirtImagesDir>/<uid>, keyed on the NUMERIC uid so the client and the
// privilege helper (which derives it from the socket peer uid) compute the same
// path. It uses os.Getuid(), which is a Linux/unix concept.
func TestLibvirtStorageDir(t *testing.T) {
	got := LibvirtStorageDir()
	want := filepath.Join(LibvirtImagesDir, strconv.Itoa(os.Getuid()))
	if got != want {
		t.Errorf("LibvirtStorageDir() = %q, want %q", got, want)
	}
}

func TestUserStorageDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", tmp)

	got := UserStorageDir()
	want := filepath.Join(tmp, "abox", "disks")
	if got != want {
		t.Errorf("UserStorageDir() = %q, want %q", got, want)
	}
}

func TestDiskInOtherUsersStorage(t *testing.T) {
	skipOnWindows(t)
	own := LibvirtStorageDir()
	other := LibvirtImagesDir + "/4242"
	if other == own {
		other = LibvirtImagesDir + "/4243"
	}
	tests := []struct {
		name       string
		storageDir string
		disk       string
		want       bool
	}{
		{"own per-user storage", own, filepath.Join(own, "instances/dev/disk.qcow2"), false},
		{"own disk, empty storage_dir", "", filepath.Join(own, "instances/dev/disk.qcow2"), false},
		{"another user's storage_dir", other, other + "/instances/dev/disk.qcow2", true},
		{"another user's disk, empty storage_dir", "", other + "/instances/dev/disk.qcow2", true},
		{"legacy monolithic layout", "", LibvirtImagesDir + "/instances/dev/disk.qcow2", false},
		{"custom storage_dir elsewhere", "/scratch/abox", "/scratch/abox/instances/dev/disk.qcow2", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DiskInOtherUsersStorage(&Instance{StorageDir: tt.storageDir}, &Paths{Disk: tt.disk})
			if got != tt.want {
				t.Errorf("DiskInOtherUsersStorage() = %v, want %v", got, tt.want)
			}
		})
	}
}
