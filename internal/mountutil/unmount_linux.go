//go:build linux

package mountutil

import (
	"fmt"
	"os/exec"
	"strings"
)

// fusermountNames are the unmount helpers abox can use, in order of
// preference. fuse 2 installs fusermount and fuse 3 installs fusermount3;
// Debian's fuse3 package also provides the old name, but on RHEL-family
// distributions a host with only fuse3 (which is what fuse-sshfs pulls in from
// RHEL 9 on) has fusermount3 alone. Both take the same -u and -z flags.
var fusermountNames = []string{"fusermount", "fusermount3"}

// FusermountPath returns the first unmount helper found on PATH.
func FusermountPath() (string, error) {
	for _, name := range fusermountNames {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("neither %s is installed", strings.Join(fusermountNames, " nor "))
}

// Unmount unmounts a FUSE/SSHFS mount on Linux via fusermount (or
// fusermount3). With force it performs a lazy unmount (-z), which detaches a
// busy mount immediately.
func Unmount(path string, force bool) error {
	bin, err := FusermountPath()
	if err != nil {
		return fmt.Errorf("failed to unmount: %w", err)
	}
	args := []string{"-u"}
	if force {
		args = append(args, "-z") // lazy unmount
	}
	args = append(args, path)

	cmd := exec.Command(bin, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to unmount: %s: %w", strings.TrimSpace(string(output)), err)
	}
	return nil
}
