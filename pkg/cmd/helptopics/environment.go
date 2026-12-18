package helptopics

import "github.com/spf13/cobra"

const environmentHelpText = `Environment Variables Reference

ABOX_LOG_LEVEL
  Set the log level. Valid values: debug, info, warn, error.
  Equivalent to --log-level flag.

  Example:
    ABOX_LOG_LEVEL=debug abox up

ABOX_LOG_FORMAT
  Set the log format. Valid values: text, json.
  Equivalent to --log-format flag. Default: text.

  Example:
    ABOX_LOG_FORMAT=json abox up

ABOX_LOG_FILE
  Write logs to a file in addition to stderr.
  Equivalent to --log-file flag.

  The file is opened in append mode with 0o600 permissions.
  Parent directories are created if needed.
  Tilde (~) is expanded to the home directory.

  Example:
    ABOX_LOG_FILE=~/.abox.log abox up

ABOX_BACKEND
  Explicitly select the VM backend by name (e.g. 'vmware'), bypassing
  auto-detection. Required to select an experimental backend, which
  auto-detection never chooses silently. The choice is recorded in the
  instance config at create time.

  Example:
    ABOX_BACKEND=vmware abox create dev

ABOX_CONF_POLICY
  How 'abox up' reconciles a diverged allowlist against abox.yaml on an
  existing instance: 'keep', 'replace', or 'prompt'. Equivalent to the
  --conf-policy flag. Default: prompt on a TTY, keep non-interactively.

  Example:
    ABOX_CONF_POLICY=replace abox up

DIFFPROG
  Program used to show the allowlist diff in 'abox up's interactive
  "show diff" option. Falls back to 'diff -u' when unset.

  Example:
    DIFFPROG="git diff --no-index" abox up

ABOX_PRIVILEGE_METHOD
  Privilege escalation method: 'pkexec' or 'sudo'.
  Default: auto-detect (prefers sudo on headless, pkexec with display).

  Use 'sudo' on headless servers without a polkit agent.

  Example:
    ABOX_PRIVILEGE_METHOD=sudo abox up

ABOX_PRIVILEGE_SOCKET
ABOX_PRIVILEGE_TOKEN
  Connect to an external privilege helper instead of spawning one.

  By default, abox spawns a new privilege helper process for each
  CLI invocation that requires elevated privileges. The helper
  exits when the command completes.

  These variables allow connecting to a pre-existing helper, which
  is primarily used for e2e testing to avoid multiple sudo prompts.

  Requirements:
    - Socket path must be in XDG_RUNTIME_DIR or /run/user/<uid>
    - Token must match what the helper expects
    - Helper must be started with matching --allowed-uid

  Example (for e2e tests):
    ABOX_PRIVILEGE_SOCKET=/run/user/1000/abox-test.sock \
    ABOX_PRIVILEGE_TOKEN=<token> abox up

XDG_DATA_HOME
  Base directory for persistent application data.
  Default: ~/.local/share

  Instance data is stored at: $XDG_DATA_HOME/abox/instances/
  Base images are stored at: $XDG_DATA_HOME/abox/base/

  Example:
    XDG_DATA_HOME=/custom/data abox create dev

XDG_RUNTIME_DIR
  Directory for runtime files (sockets, temp files).
  Default: /run/user/<uid>. Without one, abox uses $TMPDIR when it is private
  to the user (macOS), else a private $TMPDIR/abox-<uid> directory.

  Used for:
    - DNS/HTTP filter and monitor Unix sockets and PID files
    - Temporary cloud-init ISOs during creation

ABOX_TUI_HOLD
  When a progress TUI (e.g. "abox up") fails in an interactive terminal, it
  stays open so the output can be scrolled. Set to 0, false, or no to exit
  immediately instead, e.g. when automation runs abox under a pty.

CI
  Any non-empty value disables holding the TUI open on failure, like
  ABOX_TUI_HOLD=0.

XDG_CONFIG_HOME
  Base directory for configuration files.
  Default: ~/.config

  Holds the optional global config, $XDG_CONFIG_HOME/abox/config.yaml:
    version: 1
    subnet_pool: 10.10.0.0/16      # pool for new instance subnets
    storage_dir: /scratch/me/abox  # root for new instances' disk images

  Instance config is stored in XDG_DATA_HOME with instance data.

DEFAULT VALUES
  Data directory:     ~/.local/share/abox/
  Instance directory: ~/.local/share/abox/instances/<name>/
  Base images:        ~/.local/share/abox/base/
  Libvirt images:     /var/lib/libvirt/images/abox/<uid>/ (or storage_dir)

SEE ALSO
  abox help commands         Command reference
  abox help yaml             abox.yaml configuration reference
  abox help provisioning     Guest-side environment variables
`

// NewCmdEnvironment creates a help topic command for environment variables.
func NewCmdEnvironment() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "environment",
		Short: "Environment variables reference",
		Long:  environmentHelpText,
	}
	// Set Run to show Long text so command appears in its group (not "Additional help topics")
	cmd.Run = func(cmd *cobra.Command, args []string) {
		cmd.Println(cmd.Long)
	}
	return cmd
}
