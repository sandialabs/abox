//go:build linux

package privilege

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/internal/validation"
)

// This file is the helper-side authorization of egress requests: host iptables
// is global, so without it any user's root helper would rewrite any other
// user's chains — ValidateBridgeName alone only checks syntax. The model
// mirrors EnsureStorageRoot's "allowlist of one": the owned resource is
// recomputed from the socket-peer uid (never from request contents) and the
// request must name exactly that resource.
//
// The derivation below MUST match config.GenerateBridgeName; it is hardcoded here (not imported) so the
// trusted code states explicitly what it authorizes, following the
// libvirtImagesParent convention (storage_linux.go). A sync test in this
// package (tests are not TCB) asserts the two stay identical.

// ownedBridgeName recomputes the per-user bridge for (uid, instance):
// "abx-" + the first 8 bytes of sha256("<uid>/<instance>") as 11 base62 chars
// (all 64 bits fit; hex would keep only 44, cheap to collide offline).
func ownedBridgeName(uid int, instance string) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%d/%s", uid, instance))
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	v := binary.BigEndian.Uint64(h[:8])
	var out [11]byte
	for i := range out {
		out[i] = alphabet[v%62]
		v /= 62
	}
	return "abx-" + string(out[:])
}

// vmnet interface names ("vmnetN") are matched with safeVMNetName from
// validation.go — same package, so validation and authorization cannot drift.
// (The hardcoded-derivation rule above covers values copied from OTHER
// packages, not in-package definitions.)

// egressOp distinguishes rule-installing requests from teardown and read-only
// requests for authorization purposes (see authorizeBridge), and names the
// operation in audit records.
type egressOp int

const (
	egressApply  egressOp = iota // install/replace rules
	egressRemove                 // flush rules
	egressVerify                 // read rule state only
)

func (op egressOp) String() string {
	switch op {
	case egressApply:
		return "apply"
	case egressRemove:
		return "remove"
	case egressVerify:
		return "verify"
	}
	return "unknown"
}

// authorizeBridge decides whether the calling uid may run an egress operation on
// the request's bridge:
//
//  1. The bridge recomputed from (peer uid, request instance) — the caller's own
//     per-user bridge — is always authorized.
//  2. vmnetN interfaces are authorized with an audit record: they are VMware
//     infrastructure, not derivable from (uid, instance); the vmware backend is
//     an explicit experimental opt-in (ABOX_BACKEND=vmware).
//  3. Everything else is refused, including the name-only bridges of pre-v0.11
//     instances (ownership unverifiable: any user can derive them) and an empty
//     instance name, which an up-to-date abox always sends. The caller binary is
//     not trusted: leniency for a missing field would be a bypass.
func authorizeBridge(allowedUID int, req *rpc.EgressReq, op egressOp) error {
	if req.Instance == "" {
		return fmt.Errorf("egress request for bridge %q carries no instance name; "+
			"abox and abox-helper versions must match", req.Bridge)
	}
	if err := validation.ValidateInstanceName(req.Instance); err != nil {
		return fmt.Errorf("invalid instance name in egress request: %w", err)
	}

	if req.Bridge == ownedBridgeName(allowedUID, req.Instance) {
		return nil
	}

	if safeVMNetName.MatchString(req.Bridge) {
		logging.Audit("privilege-helper.egress", "warning", fmt.Sprintf("%s on shared vmnet interface (ownership not derivable)", op),
			"bridge", req.Bridge, "instance", req.Instance, "caller_uid", allowedUID)
		return nil
	}

	return fmt.Errorf("bridge %q is not derivable from instance %q for uid %d",
		req.Bridge, req.Instance, allowedUID)
}
