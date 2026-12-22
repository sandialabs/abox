//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testProvision tests the provision command.
func testProvision(t *testing.T, inst *testInstance) {
	env := inst.env

	// Create temp directory for test scripts
	tempDir, err := os.MkdirTemp("", "abox-e2e-provision-")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	t.Run("basic", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Create a simple provision script that creates a marker file
		scriptPath := filepath.Join(tempDir, "basic.sh")
		script := `#!/bin/bash
touch /tmp/provision-marker
echo "Provision script executed"
`
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			t.Fatalf("Failed to write script: %v", err)
		}

		result := env.mustRun("provision", inst.name, "-s", scriptPath)
		if !strings.Contains(result.Stdout, "Provision completed successfully") {
			t.Errorf("Expected success message, got: %s", result.Stdout)
		}

		// Verify the marker file was created
		checkResult := inst.ssh("ls", "/tmp/provision-marker")
		if !checkResult.Success() {
			t.Error("Provision script should have created marker file")
		}
	})

	t.Run("env-vars", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Create a script that outputs environment variables
		scriptPath := filepath.Join(tempDir, "env-vars.sh")
		script := `#!/bin/bash
echo "ABOX_NAME=$ABOX_NAME"
echo "ABOX_USER=$ABOX_USER"
echo "ABOX_IP=$ABOX_IP"
echo "ABOX_GATEWAY=$ABOX_GATEWAY"
echo "ABOX_SUBNET=$ABOX_SUBNET"
`
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			t.Fatalf("Failed to write script: %v", err)
		}

		result := env.mustRun("provision", inst.name, "-s", scriptPath)

		// Verify environment variables were set
		if !strings.Contains(result.Stdout, "ABOX_NAME="+inst.name) {
			t.Errorf("Expected ABOX_NAME=%s, got: %s", inst.name, result.Stdout)
		}
		expectedUser := getDefaultUser(getBaseImage())
		if !strings.Contains(result.Stdout, "ABOX_USER="+expectedUser) {
			t.Errorf("Expected ABOX_USER=%s, got: %s", expectedUser, result.Stdout)
		}
		if !strings.Contains(result.Stdout, "ABOX_IP=") {
			t.Error("Expected ABOX_IP to be set")
		}
		if !strings.Contains(result.Stdout, "ABOX_GATEWAY=") {
			t.Error("Expected ABOX_GATEWAY to be set")
		}
		if !strings.Contains(result.Stdout, "ABOX_SUBNET=") {
			t.Error("Expected ABOX_SUBNET to be set")
		}
	})

	t.Run("overlay", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// Create an overlay directory with a test file
		overlayDir := filepath.Join(tempDir, "overlay")
		if err := os.MkdirAll(overlayDir, 0o755); err != nil {
			t.Fatalf("Failed to create overlay dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(overlayDir, "overlay-file.txt"), []byte("overlay content"), 0o644); err != nil {
			t.Fatalf("Failed to write overlay file: %v", err)
		}

		// Create a script that reads from the overlay
		scriptPath := filepath.Join(tempDir, "overlay.sh")
		script := `#!/bin/bash
if [ -f /tmp/abox/overlay/overlay-file.txt ]; then
    echo "OVERLAY_CONTENT=$(cat /tmp/abox/overlay/overlay-file.txt)"
else
    echo "ERROR: overlay file not found"
    exit 1
fi
`
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			t.Fatalf("Failed to write script: %v", err)
		}

		result := env.mustRun("provision", inst.name, "-s", scriptPath, "--overlay", overlayDir)
		if !strings.Contains(result.Stdout, "OVERLAY_CONTENT=overlay content") {
			t.Errorf("Expected overlay content to be read, got: %s", result.Stdout)
		}
	})

	t.Run("apply overlay template", func(t *testing.T) {
		env, inst := env.sub(t), inst.sub(t)
		// A nested file must land at its path under /, not under /overlay/
		applyDir := filepath.Join(tempDir, "apply-overlay")
		target := filepath.Join(applyDir, "etc", "abox-e2e", "applied.txt")
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatalf("Failed to create overlay dir: %v", err)
		}
		if err := os.WriteFile(target, []byte("applied"), 0o644); err != nil {
			t.Fatalf("Failed to write overlay file: %v", err)
		}

		// The template abox init writes, as shipped
		applyScript, err := filepath.Abs(filepath.Join("..", "pkg", "cmd", "init", "templates", "apply-overlay.sh"))
		if err != nil {
			t.Fatalf("Failed to resolve apply-overlay.sh: %v", err)
		}
		checkPath := filepath.Join(tempDir, "check-applied.sh")
		check := `#!/bin/bash
echo "APPLIED=$(cat /etc/abox-e2e/applied.txt 2>/dev/null)"
[ -e /overlay ] && echo "STRAY_OVERLAY_DIR"
rm -rf /etc/abox-e2e
true
`
		if err := os.WriteFile(checkPath, []byte(check), 0o755); err != nil {
			t.Fatalf("Failed to write script: %v", err)
		}

		result := env.mustRun("provision", inst.name, "-s", applyScript, "-s", checkPath, "--overlay", applyDir)
		if !strings.Contains(result.Stdout, "APPLIED=applied") {
			t.Errorf("Expected overlay file at /etc/abox-e2e/applied.txt, got: %s", result.Stdout)
		}
		if strings.Contains(result.Stdout, "STRAY_OVERLAY_DIR") {
			t.Errorf("apply-overlay.sh copied the overlay directory itself to /overlay: %s", result.Stdout)
		}
	})
}
