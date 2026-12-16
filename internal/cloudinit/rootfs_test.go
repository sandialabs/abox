package cloudinit

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// runRootFSWriteback runs the writeback script with findmnt reporting fstype
// for / and xfs_io stubbed to log its arguments; it returns the log.
func runRootFSWriteback(t *testing.T, fstype string) string {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	logPath := filepath.Join(root, "log")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"findmnt": "echo " + fstype,
		"xfs_io":  `echo "xfs_io $*" >> ` + logPath,
		"sleep":   "exit 0", // the backup thaw fires at once instead of after 10s
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", rootFSWritebackScript)
	cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("writeback script failed: %v\n%s", err, out)
	}
	// The backup thaw runs in the background; give it a moment to log.
	var b []byte
	for range 50 {
		var err error
		if b, err = os.ReadFile(logPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if fstype != "xfs" || strings.Count(string(b), "\n") >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return string(b)
}

func TestRootFSWritebackFreezesXFSInOneProcess(t *testing.T) {
	log := runRootFSWriteback(t, "xfs")
	// The freeze and its thaw are one xfs_io invocation (a separate thaw exec
	// could block on the frozen root); the only other call is the backup thaw.
	calls := strings.Split(strings.TrimSpace(log), "\n")
	slices.Sort(calls)
	want := []string{"xfs_io -x -c freeze -c thaw /", "xfs_io -x -c thaw /"}
	if !slices.Equal(calls, want) {
		t.Errorf("xfs_io calls = %q, want %q", calls, want)
	}
}

func TestRootFSWritebackSkipsNonXFS(t *testing.T) {
	if log := runRootFSWriteback(t, "ext4"); log != "" {
		t.Errorf("non-XFS root must not be frozen; xfs_io calls:\n%s", log)
	}
}

func TestGenerateUserDataRootFSWritebackRunsFirst(t *testing.T) {
	cfg := &Config{
		Hostname:     "test-vm",
		Username:     "ubuntu",
		SSHPublicKey: testSSHPubKey,
		Contributors: []Contributor{
			&RootFSWritebackContributor{},
			&TimesyncContributor{},
		},
	}
	data, err := GenerateUserData(cfg)
	if err != nil {
		t.Fatalf("GenerateUserData: %v", err)
	}
	var doc struct {
		Runcmd []any `yaml:"runcmd"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("user-data is not valid YAML: %v\n%s", err, data)
	}
	if len(doc.Runcmd) < 2 {
		t.Fatalf("want writeback plus timesync runcmd entries, got %q", doc.Runcmd)
	}
	if first, _ := doc.Runcmd[0].(string); first != rootFSWritebackScript {
		t.Errorf("first runcmd entry is not the writeback script byte-for-byte:\n%v", doc.Runcmd[0])
	}
	if !strings.Contains(string(data), "systemctl enable --now abox-timesync.timer") {
		t.Error("timesync runcmd missing alongside the writeback")
	}
}

func TestGenerateUserDataFinalSyncRunsLast(t *testing.T) {
	cfg := &Config{
		Hostname:     "test-vm",
		Username:     "ubuntu",
		SSHPublicKey: testSSHPubKey,
		Contributors: []Contributor{
			&RootFSWritebackContributor{},
			&ProxyContributor{Gateway: "10.10.10.1", HTTPPort: 8080, CACert: testCACert},
			&FinalSyncContributor{},
		},
	}
	data, err := GenerateUserData(cfg)
	if err != nil {
		t.Fatalf("GenerateUserData: %v", err)
	}
	var doc struct {
		Runcmd []any `yaml:"runcmd"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("user-data is not valid YAML: %v\n%s", err, data)
	}
	if n := len(doc.Runcmd); n < 3 || doc.Runcmd[n-1] != "sync" {
		t.Fatalf("last runcmd entry = %v, want sync after the CA update; all: %q", doc.Runcmd[len(doc.Runcmd)-1], doc.Runcmd)
	}
	var caIdx = -1
	for i, e := range doc.Runcmd {
		if s, _ := e.(string); strings.Contains(s, "update-ca-trust") {
			caIdx = i
		}
	}
	if caIdx < 0 || caIdx >= len(doc.Runcmd)-1 {
		t.Errorf("CA update (index %d) must run before the final sync", caIdx)
	}
}
