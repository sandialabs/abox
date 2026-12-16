//go:build darwin

package privilege

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/grpc"

	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/pfvalidate"
	"github.com/sandialabs/abox/internal/rpc"
)

// pfctlPath is the absolute path to pfctl. macOS ships it at /sbin/pfctl and the
// helper always runs as root (via sudo), so an absolute path is used directly
// (defense-in-depth against PATH manipulation) rather than resolved via
// exec.LookPath.
const pfctlPath = "/sbin/pfctl"

// resolvePlatformCommands is a no-op on darwin: pfctl is invoked at its fixed
// absolute path (pfctlPath). Kept to satisfy the ResolveCommands seam.
func resolvePlatformCommands() error {
	return nil
}

// registerHelperServices registers the darwin privileged services with the gRPC
// server. On darwin the helper enforces egress via pfctl (the Pf service).
func registerHelperServices(server *grpc.Server, allowedUID int) {
	rpc.RegisterPfServer(server, newPfServer(allowedUID))
}

// PfServer implements the gRPC Pf service on macOS. It loads per-instance
// egress rules into the caller's per-user pf anchor (abox/u<uid>_<instance>,
// derived from allowedUID — the socket peer uid). Rules key on the instance's
// deterministic /24 subnet (passed in the request and independently enforced by
// validatePFRules), not the VM's DHCP IP, because the generic egress lifecycle
// applies rules before the guest has a lease.
type PfServer struct {
	rpc.UnimplementedPfServer
	allowedUID int
}

// newPfServer constructs a PfServer for the given allowed client UID.
func newPfServer(allowedUID int) *PfServer {
	return &PfServer{allowedUID: allowedUID}
}

// Ping handles the health-check RPC.
func (s *PfServer) Ping(_ context.Context, _ *rpc.Empty) (*rpc.StringMsg, error) {
	return pingReply(), nil
}

// Shutdown gracefully terminates the helper process. Mirrors the Egress
// server's Shutdown: GracefulStop lets server.Serve() in RunHelper return so
// deferred socket cleanup runs.
func (s *PfServer) Shutdown(_ context.Context, _ *rpc.Empty) (*rpc.Empty, error) {
	shutdownServerAsync()
	return &rpc.Empty{}, nil
}

// Enable turns on pf (if needed) and wires the abox/* anchor references into
// /etc/pf.conf so the kernel descends into the per-instance sub-anchors.
//
// On first run /etc/pf.conf is updated atomically (one rdr reference in the
// translation section, one anchor reference in the filter section, each placed
// adjacent to the corresponding com.apple/* Apple marker) and the main ruleset
// is reloaded. Subsequent calls detect the existing references and no-op. If the
// Apple markers are absent, the file is left untouched and a clear error is
// returned (see ensureAnchorReferences).
func (s *PfServer) Enable(_ context.Context, _ *rpc.Empty) (*rpc.Empty, error) {
	changed, err := ensureAnchorReferences(PfconfDefaultPath)
	if err != nil {
		return nil, fmt.Errorf("failed to wire PF anchor references: %w", err)
	}
	if changed {
		if err := reloadPfConf(); err != nil {
			// Roll back the file edit so the user isn't left with a pf.conf
			// referencing anchors that the kernel rejected for unrelated
			// reasons. Surface both errors if rollback itself fails — silent
			// rollback failure would leave pf.conf in an unknown state.
			if _, rmErr := removeAnchorReferences(PfconfDefaultPath); rmErr != nil {
				logging.Audit("PF rollback failed",
					"action", logging.ActionPfctlWireAnchors,
					"error", rmErr.Error(),
				)
				return nil, fmt.Errorf(
					"pfctl -f %s failed after wiring anchors: %w "+
						"(rollback also failed: %v — pf.conf may be left "+
						"with abox references)",
					PfconfDefaultPath, err, rmErr)
			}
			return nil, fmt.Errorf("pfctl -f %s failed after wiring anchors: %w",
				PfconfDefaultPath, err)
		}
		logging.Audit("PF anchor references wired into /etc/pf.conf",
			"action", logging.ActionPfctlWireAnchors,
		)
	}

	cmd, err := safeCommand("-e")
	if err != nil {
		return nil, err
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		// pfctl -e exits non-zero when pf is already enabled on some macOS
		// versions; treat that as success (idempotent).
		if strings.Contains(string(output), "already enabled") {
			return &rpc.Empty{}, nil
		}
		return nil, fmt.Errorf("failed to enable PF: %s: %w", string(output), err)
	}
	return &rpc.Empty{}, nil
}

// anchorFor derives the caller's per-user anchor for an instance. The uid comes
// from the socket peer credentials (allowedUID), never from the request, so one
// user's helper can never name — and therefore never load into or flush —
// another user's per-user anchor.
func (s *PfServer) anchorFor(instance string) string {
	return pfvalidate.AnchorName(s.allowedUID, instance)
}

// LoadAnchor validates the request and loads the per-instance rules into the
// caller's per-user anchor (abox/u<uid>_<instance>, see pfvalidate.AnchorName).
// The rules are fed to pfctl on STDIN (`-f -`) rather than via a temp file,
// which avoids any predictable-path / symlink race on the rules file. All three
// request fields are re-validated server-side because client-side validation is
// not a trust boundary: a token-holding caller could otherwise load arbitrary pf
// text or rules keyed on another instance's subnet.
//
// validatePFRules binds every rule to the declared subnet, but on its own it
// does not stop a caller from declaring a subnet that a DIFFERENT anchor
// (another user's instance, or a legacy unowned anchor) already governs. pf
// evaluates the abox/* children in order with `quick` first-match, so a second
// anchor keyed on the same subnet could pass that guest's traffic to a proxy or
// DNS port the caller controls before the owner's terminal deny is reached.
// requireSubnetUnclaimed refuses that by querying the live anchors.
func (s *PfServer) LoadAnchor(_ context.Context, req *rpc.PfAnchorReq) (*rpc.Empty, error) {
	if err := validateInstanceName(req.GetInstance()); err != nil {
		return nil, err
	}
	// validatePFRules validates the subnet (valid /24 CIDR) and binds every rule
	// token to it.
	if err := validatePFRules(req.GetRules(), req.GetSubnet()); err != nil {
		return nil, fmt.Errorf("invalid PF rules: %w", err)
	}

	anchor := s.anchorFor(req.GetInstance())
	if err := requireSubnetUnclaimed(anchor, req.GetSubnet()); err != nil {
		return nil, err
	}
	cmd, err := safeCommand("-a", anchor, "-f", "-")
	if err != nil {
		return nil, err
	}
	cmd.Stdin = strings.NewReader(req.GetRules())
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to load PF rules: %s: %w", out.String(), err)
	}

	logging.Audit("pfctl anchor loaded",
		"action", logging.ActionPfctlLoadAnchor,
		"instance", req.GetInstance(),
		"anchor", anchor,
		"caller_uid", s.allowedUID,
	)

	return &rpc.Empty{}, nil
}

// FlushAnchor removes all rules from the caller's per-user anchor for the
// instance (idempotent).
//
// It also flushes a legacy (pre-multi-user) "abox/<instance>" anchor if one is
// loaded, so an instance that was running across the upgrade does not leave its
// old rules behind after `abox stop`. Legacy anchors carry no owner, so this is
// allowed for any caller and audit-logged — the same residual policy the Linux
// helper applies to legacy-named bridges (see docs/security.md). Flushing only
// removes rules; the helper never LOADS into a legacy anchor. A legacy flush
// failure is logged, not returned: the caller's own anchor is what this RPC
// guarantees.
func (s *PfServer) FlushAnchor(_ context.Context, req *rpc.PfInstanceReq) (*rpc.Empty, error) {
	if err := validateInstanceName(req.GetInstance()); err != nil {
		return nil, err
	}

	anchor := s.anchorFor(req.GetInstance())
	if err := flushAnchor(anchor); err != nil {
		return nil, err
	}
	logging.Audit("pfctl anchor flushed",
		"action", logging.ActionPfctlFlushAnchor,
		"instance", req.GetInstance(),
		"anchor", anchor,
		"caller_uid", s.allowedUID,
	)

	legacy := pfvalidate.LegacyAnchorName(req.GetInstance())
	if children, err := listChildAnchors(); err != nil {
		logging.Warn("could not list pf anchors; skipping legacy anchor flush", "anchor", legacy, "error", err)
	} else if slices.Contains(children, legacy) {
		if err := flushAnchor(legacy); err != nil {
			logging.Warn("failed to flush legacy pf anchor", "anchor", legacy, "error", err)
		} else {
			logging.Audit("legacy pfctl anchor flushed (unowned; any caller may flush)",
				"action", logging.ActionPfctlFlushAnchor,
				"instance", req.GetInstance(),
				"anchor", legacy,
				"caller_uid", s.allowedUID,
			)
		}
	}

	return &rpc.Empty{}, nil
}

// flushAnchor runs `pfctl -a <anchor> -F all`.
func flushAnchor(anchor string) error {
	cmd, err := safeCommand("-a", anchor, "-F", "all")
	if err != nil {
		return err
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to flush PF anchor %s: %s: %w", anchor, strings.TrimSpace(string(output)), err)
	}
	return nil
}

// pfctlQuery runs a read-only pfctl query and returns its stdout. A var so tests
// can feed canned pfctl output (pfctl itself is unavailable off macOS/root).
// Stdout only: pfctl prints advisory noise (e.g. "No ALTQ support in kernel")
// on stderr even on success.
var pfctlQuery = func(args ...string) (string, error) {
	cmd, err := safeCommand(args...)
	if err != nil {
		return "", err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("pfctl %s: %s: %w", strings.Join(args, " "), strings.TrimSpace(stderr.String()), err)
	}
	return string(out), nil
}

// listChildAnchors returns the anchors directly under abox/ (`pfctl -a abox -s
// Anchors`), e.g. ["abox/u501_dev", "abox/legacy"].
func listChildAnchors() ([]string, error) {
	out, err := pfctlQuery("-a", pfvalidate.AnchorRoot, "-s", "Anchors")
	if err != nil {
		return nil, err
	}
	return parseChildAnchors(out), nil
}

// parseChildAnchors extracts abox/<child> anchor paths from `pfctl -s Anchors`
// output. Lenient by design (one path per line, surrounding whitespace ignored);
// anything not directly under abox/ is dropped.
func parseChildAnchors(out string) []string {
	var anchors []string
	prefix := pfvalidate.AnchorRoot + "/"
	for line := range strings.SplitSeq(out, "\n") {
		a := strings.TrimSpace(line)
		if !strings.HasPrefix(a, prefix) || strings.Contains(a[len(prefix):], "/") || len(a) == len(prefix) {
			continue
		}
		anchors = append(anchors, a)
	}
	return anchors
}

// requireSubnetUnclaimed refuses to load subnet into own when any OTHER anchor
// under abox/ already carries filter or rdr rules keyed on that subnet. Fails
// closed: if the live anchors cannot be queried, the load is refused (a silently
// skipped check would reopen the cross-anchor hijack this exists to close).
func requireSubnetUnclaimed(own, subnet string) error {
	network, _, err := pfvalidate.ParseSubnet24(subnet)
	if err != nil {
		return err
	}
	cidr := network.String()
	children, err := listChildAnchors()
	if err != nil {
		return fmt.Errorf("cannot verify subnet %s is unclaimed by other pf anchors: %w", cidr, err)
	}
	for _, a := range children {
		if a == own {
			continue
		}
		for _, section := range []string{"rules", "nat"} {
			out, err := pfctlQuery("-a", a, "-s", section)
			if err != nil {
				return fmt.Errorf("cannot verify subnet %s is unclaimed by pf anchor %s: %w", cidr, a, err)
			}
			if rulesReferenceSubnet(out, cidr) {
				logging.Audit("pfctl anchor load refused: subnet claimed by another anchor",
					"action", logging.ActionPfctlLoadAnchor,
					"anchor", own,
					"conflicting_anchor", a,
					"subnet", cidr,
				)
				hint := ""
				// Per-user anchors always contain '_'; legacy names never can.
				if !strings.Contains(a, "_") {
					hint = fmt.Sprintf(" (a pre-v0.11 anchor; if it is yours, run 'abox stop' on that instance or 'sudo pfctl -a %s -F all' to flush it, then start again)", a)
				}
				return fmt.Errorf("subnet %s is already governed by pf anchor %s%s; refusing to load a second anchor for it", cidr, a, hint)
			}
		}
	}
	return nil
}

// rulesReferenceSubnet reports whether any whitespace-separated token of
// pfctl rule output equals cidr exactly (so 10.0.0.0/24 never matches
// 110.0.0.0/24).
func rulesReferenceSubnet(out, cidr string) bool {
	return slices.Contains(strings.Fields(out), cidr)
}

// TeardownConfig removes the abox-managed anchor references from /etc/pf.conf
// and reloads the main ruleset.
func (s *PfServer) TeardownConfig(_ context.Context, _ *rpc.Empty) (*rpc.Empty, error) {
	changed, err := removeAnchorReferences(PfconfDefaultPath)
	if err != nil {
		return nil, fmt.Errorf("failed to remove PF anchor references: %w", err)
	}
	if !changed {
		return &rpc.Empty{}, nil
	}

	// The file edit has already landed, so audit it before attempting the
	// reload: the references are gone from pf.conf whether or not the kernel
	// accepts the new main ruleset, and the audit trail must reflect that.
	logging.Audit("PF anchor references removed from /etc/pf.conf",
		"action", logging.ActionPfctlTeardown,
	)

	if err := reloadPfConf(); err != nil {
		// A pf.conf that was already unparseable (e.g. an unterminated final
		// statement from some other tool) fails to reload no matter what we
		// remove. Say plainly that the removal succeeded so the user doesn't
		// re-run teardown chasing a failure that isn't abox's to fix.
		return nil, fmt.Errorf(
			"abox anchor references were removed from %s, but reloading the "+
				"main ruleset failed — pf.conf has a problem unrelated to those "+
				"references and is likely also failing to load at boot: %w",
			PfconfDefaultPath, err)
	}

	logging.Audit("PF main ruleset reloaded after teardown",
		"action", logging.ActionPfctlTeardown,
	)
	return &rpc.Empty{}, nil
}

// reloadPfConf reloads the main PF ruleset from /etc/pf.conf.
func reloadPfConf() error {
	cmd, err := safeCommand("-f", PfconfDefaultPath)
	if err != nil {
		return err
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(string(output)), err)
	}
	return nil
}
