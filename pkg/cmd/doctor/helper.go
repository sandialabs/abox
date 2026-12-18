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
		err := factory.PingExternalHelper(socket, os.Getenv(factory.EnvPrivilegeToken))
		return []CheckResult{externalHelperResult(socket, err)}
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

// externalHelperResult grades the outcome of pinging an explicitly configured
// external helper (factory.PingExternalHelper). Not answering, or a version a
// release CLI would refuse, is a failure: the user asked for this helper and
// nothing will fall back cleanly. A dev-build version skew is only a warning,
// matching what adopting the helper does. Pure for testability.
func externalHelperResult(socket string, err error) CheckResult {
	result := CheckResult{Name: CheckNamePrivHelper}
	if err == nil {
		result.Passed = true
		result.Details = "external helper at " + socket
		return result
	}
	result.Details = "external helper (" + socket + "): " + err.Error()
	if _, dev := errors.AsType[*privilege.HelperVersionWarning](err); dev {
		result.Warn = true
		result.Hint = "restart the helper behind " + factory.EnvPrivilegeSocket + " from this abox build to keep them in sync"
		return result
	}
	result.Hint = "check the helper process behind " + factory.EnvPrivilegeSocket + ", or unset it to use the default escalation"
	return result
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
	// An unverifiable helper version follows the same release-strict,
	// dev-warn policy as a mismatch: a release CLI would refuse a helper it
	// cannot match, so doctor must not exit 0 for it.
	unverifiable := func(details string) CheckResult {
		result.Warn = !privilege.IsReleaseBuild()
		result.Details = details
		result.Hint = factory.SetuidHelperRemedy(helperPath)
		return result
	}
	out, err := exec.CommandContext(ctx, helperPath, "--version").Output()
	if err != nil {
		return unverifiable("could not determine helper version: " + err.Error())
	}

	helperVersion, helperCommit, ok := parseHelperVersion(string(out))
	if !ok {
		return unverifiable("unrecognized --version output: " + strings.TrimSpace(string(out)))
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
	result.Hint = factory.SetuidHelperRemedy(helperPath)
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
