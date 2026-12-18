package privilege

// Version handshake between the CLI and the privilege helper, carried in the
// body of the (previously empty) Ping reply. This file is deliberately
// untagged: CheckHelperVersion is called from pkg/cmd/factory, which compiles
// on every GOOS, so the parser must too. The reply builder (pingReplyBody)
// lives next to the parser so the two sides of the format cannot drift.

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sandialabs/abox/internal/version"
)

// pingResponsePrefix is the first token of the Ping RPC response body.
const pingResponsePrefix = "pong"

// pingReplyBody builds the Ping response body sent by the helper:
// "pong <version> <commit>", using this binary's build-time version info.
func pingReplyBody() string {
	return fmt.Sprintf("%s %s %s", pingResponsePrefix, version.Version, version.Commit)
}

// HelperVersionWarning is returned by CheckHelperVersion for a version skew
// when the CLI is a development build (an untagged or dirty `git describe`,
// or plain `go build`). It is advisory: callers print it and continue, so the
// dev loop doesn't require `sudo make install-helper` after every commit.
type HelperVersionWarning struct {
	msg string
}

func (w *HelperVersionWarning) Error() string { return w.msg }

// releaseVersionRE matches a tagged release version: semver core plus an
// optional prerelease that starts with a letter ("1.2.3", "v1.2.3-rc.1").
// `git describe` dev versions ("v1.2.3-4-gabc1234") fail it because their
// suffix starts with a digit; "-dirty" is excluded separately.
var releaseVersionRE = regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[A-Za-z][0-9A-Za-z.]*)?$`)

// isReleaseVersion reports whether v is a tagged, clean release build.
func isReleaseVersion(v string) bool {
	return releaseVersionRE.MatchString(v) && !strings.Contains(v, "dirty")
}

// IsReleaseBuild reports whether this binary is a tagged, clean release build,
// i.e. whether helper version mismatches are enforced (not just warned about).
func IsReleaseBuild() bool {
	return isReleaseVersion(version.Version)
}

// minCommitPrefix is the shortest commit abbreviation accepted as a match for a
// longer one (`git rev-parse --short` never goes below 7).
const minCommitPrefix = 7

// commitsMatch reports whether two commit ids name the same commit, allowing
// one to be an abbreviation of the other: the Makefile injects
// `git rev-parse --short` while goreleaser injects the full SHA.
func commitsMatch(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	return len(a) >= minCommitPrefix && strings.HasPrefix(b, a)
}

// CheckHelperVersion verifies that the helper's Ping reply body reports this
// binary's version and commit. A leading "v" is ignored (goreleaser strips it,
// `git describe` keeps it) and either commit may be an abbreviation of the
// other.
//
// For a release CLI any mismatch is a hard error: a stale installed helper
// (e.g. an old setuid abox-helper, or a leftover dev build from an earlier
// `make install-helper`) must not perform privileged operations built from
// different code. For a development CLI the mismatch is returned as a
// *HelperVersionWarning instead, which callers report without failing.
//
// A bare "pong" (a helper that predates version reporting) follows the same
// rule. Anything unparseable is always an error.
//
// Known limitation: two plain `go build` binaries both report "dev"/"none"
// and therefore match silently.
func CheckHelperVersion(replyBody string) error {
	fields := strings.Fields(replyBody)
	switch {
	case len(fields) == 0 || fields[0] != pingResponsePrefix:
		return fmt.Errorf("unexpected ping reply from privilege helper: %q", replyBody)
	case len(fields) == 1:
		// Old helper that predates version reporting: replied with a bare "pong".
		return versionMismatch(fmt.Sprintf("privilege helper is too old to report its version; "+
			"upgrade it so it matches the CLI (%s)", cliVersion()))
	case len(fields) != 3:
		return fmt.Errorf("malformed ping reply from privilege helper: %q", replyBody)
	}
	return CompareHelperVersion(fields[1], fields[2])
}

// CompareHelperVersion applies CheckHelperVersion's matching rules and
// release-strict, dev-warn policy to a helper version and commit obtained some
// other way (doctor reads them from `abox-helper --version` rather than
// spawning the helper): nil on a match, a *HelperVersionWarning for a dev
// CLI's mismatch, an error for a release CLI's.
func CompareHelperVersion(helperVersion, helperCommit string) error {
	if strings.TrimPrefix(helperVersion, "v") == strings.TrimPrefix(version.Version, "v") &&
		commitsMatch(helperCommit, version.Commit) {
		return nil
	}

	// %q for the helper-reported fields: they come from the remote peer, and
	// quoting escapes any control characters (e.g. terminal escapes) before
	// the string reaches the user's terminal.
	return versionMismatch(fmt.Sprintf("privilege helper version mismatch: helper is %q (commit %q) but CLI is %s; "+
		"upgrade or reinstall the helper so it matches the CLI",
		helperVersion, helperCommit, cliVersion()))
}

// cliVersion renders this binary's version and commit for mismatch messages.
func cliVersion() string {
	return fmt.Sprintf("%s (%s)", version.Version, version.Commit)
}

// versionMismatch applies the release-strict, dev-warn policy to msg.
func versionMismatch(msg string) error {
	if isReleaseVersion(version.Version) {
		return errors.New(msg)
	}
	return &HelperVersionWarning{msg: msg}
}
