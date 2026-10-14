package doctor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/sandialabs/abox/internal/privilege"
	"github.com/sandialabs/abox/pkg/cmd/factory"
)

// helperVersionTimeout bounds the `abox-helper --version` exec.
const helperVersionTimeout = 2 * time.Second

// checkPrivilegeHelper reports privilege-helper health. Today a helper that
// fails the setuid criteria is silently skipped (debug log only) and abox falls
// back to interactive sudo/pkexec — the "mysterious password prompt". This
// check names the failed criterion instead.
func checkPrivilegeHelper(st *runState) []CheckResult {
	result := CheckResult{Name: CheckNamePrivHelper}

	// An explicitly configured external helper that does not answer is a hard
	// error: the user asked for it and nothing will fall back cleanly.
	if socket := os.Getenv(factory.EnvPrivilegeSocket); socket != "" {
		if err := factory.PingExternalHelper(socket, os.Getenv(factory.EnvPrivilegeToken)); err != nil {
			result.Details = "external helper (" + socket + "): " + err.Error()
			result.Hint = "check the helper process behind " + factory.EnvPrivilegeSocket + ", or unset it to use the default escalation"
			return []CheckResult{result}
		}
		result.Passed = true
		result.Details = "external helper at " + socket
		return []CheckResult{result}
	}

	diag := factory.DiagnoseSetuidHelper()
	if !diag.OK {
		// Advisory: privileged operations still work via sudo/pkexec prompts.
		result.Warn = true
		result.Details = diag.Reason
		if diag.Path != "" {
			result.Details = diag.Path + ": " + diag.Reason
		}
		result.Hint = "privileged operations will prompt via sudo/pkexec; see docs/privilege-helper.md for setuid helper setup"
		return []CheckResult{result}
	}

	result.Passed = true
	result.Details = diag.Path
	return []CheckResult{result, checkHelperVersion(diag.Path)}
}

// checkHelperVersion grades the installed setuid helper against this abox
// binary with the same rules the helper handshake applies
// (privilege.CompareHelperVersion): a release CLI refuses a mismatched helper,
// so that is a failure; a dev CLI only warns. The version is read from
// `abox-helper --version` — read-only, without spawning the helper daemon.
func checkHelperVersion(helperPath string) CheckResult {
	result := CheckResult{Name: CheckNameHelperVersion}

	ctx, cancel := context.WithTimeout(context.Background(), helperVersionTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, helperPath, "--version").Output()
	if err != nil {
		result.Warn = true
		result.Details = "could not determine helper version: " + err.Error()
		return result
	}

	helperVersion, helperCommit, ok := parseHelperVersion(string(out))
	if !ok {
		result.Warn = true
		result.Details = "unrecognized --version output: " + strings.TrimSpace(string(out))
		return result
	}

	err = privilege.CompareHelperVersion(helperVersion, helperCommit)
	if err == nil {
		result.Passed = true
		result.Details = helperVersion
		return result
	}
	if _, dev := errors.AsType[*privilege.HelperVersionWarning](err); dev {
		result.Warn = true
	}
	result.Details = err.Error()
	result.Hint = "reinstall the helper with `make install-helper` to keep them in sync"
	return result
}

// parseHelperVersion extracts the version and commit from abox-helper
// --version output: "abox-helper <version> (commit: <sha>, built: <date>)".
func parseHelperVersion(out string) (ver, commit string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) < 4 || fields[0] != "abox-helper" || fields[2] != "(commit:" {
		return "", "", false
	}
	return fields[1], strings.TrimRight(fields[3], ",)"), true
}
