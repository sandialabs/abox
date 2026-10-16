package privilege

// Version handshake between the CLI and the privilege helper, carried in the
// body of the (previously empty) Ping reply. This file is deliberately
// untagged: CheckHelperVersion is called from pkg/cmd/factory, which compiles
// on every GOOS, so the parser must too. The reply builder (pingReplyBody)
// lives next to the parser so the two sides of the format cannot drift.

import (
	"fmt"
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

// CheckHelperVersion verifies that the helper's Ping reply body reports
// exactly this binary's version and commit. Any mismatch is a hard error:
// a stale installed helper (e.g. an old setuid abox-helper left behind after
// upgrading the CLI) must not be allowed to perform privileged operations
// built from different code.
//
// A bare "pong" (a helper that predates version reporting) is also rejected,
// as is anything unparseable.
//
// Known limitation: two plain `go build` binaries both report "dev"/"none"
// and therefore pass. That is unavoidable without build metadata, and it is
// not the skew scenario that matters here — the one that does is an installed
// setuid helper left behind after the CLI was reinstalled, and installed
// builds carry LDFLAGS-injected version info.
func CheckHelperVersion(replyBody string) error {
	cliVersion := fmt.Sprintf("%s (%s)", version.Version, version.Commit)

	fields := strings.Fields(replyBody)
	switch {
	case len(fields) == 0 || fields[0] != pingResponsePrefix:
		return fmt.Errorf("unexpected ping reply from privilege helper: %q", replyBody)
	case len(fields) == 1:
		// Old helper that predates version reporting: replied with a bare "pong".
		return fmt.Errorf("privilege helper is too old to report its version; "+
			"reinstall the helper with 'make install-helper' (or your package manager) so it matches the CLI (%s)",
			cliVersion)
	case len(fields) != 3:
		return fmt.Errorf("malformed ping reply from privilege helper: %q", replyBody)
	}

	if fields[1] != version.Version || fields[2] != version.Commit {
		// %q for the helper-reported fields: they come from the remote peer, and
		// quoting escapes any control characters (e.g. terminal escapes) before
		// the string reaches the user's terminal.
		return fmt.Errorf("privilege helper version mismatch: helper is %q (commit %q) but CLI is %s; "+
			"reinstall the helper with 'make install-helper' (or your package manager) so it matches the CLI",
			fields[1], fields[2], cliVersion)
	}

	return nil
}
