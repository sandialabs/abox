//go:build linux

package privilege

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/sandialabs/abox/internal/iptables"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/pfvalidate"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/internal/validation"
)

// Supported iptables protocols for DNS/HTTP redirect rules.
const (
	protoTCP = "tcp"
	protoUDP = "udp"
)

// resolvedIptables holds the absolute path to iptables, resolved once at
// startup and cached for the process lifetime. iptables is the only external
// command the egress helper invokes.
var (
	iptablesMu   sync.RWMutex
	iptablesAbs  string
	ip6tablesAbs string
)

// iptablesPath returns the resolved absolute path for iptables, falling back to
// the bare name if ResolveCommands hasn't been called (backwards compatibility).
func iptablesPath() string {
	iptablesMu.RLock()
	defer iptablesMu.RUnlock()

	if iptablesAbs != "" {
		return iptablesAbs
	}
	return "iptables"
}

// ip6tablesPath returns the resolved absolute path for ip6tables, or "" if it
// was not found at resolution time. Callers must treat "" as "ip6tables
// unavailable" and decide (fail-closed) based on whether IPv6 is actually
// enabled on the host (see ensureIPv6Denied).
func ip6tablesPath() string {
	iptablesMu.RLock()
	defer iptablesMu.RUnlock()
	return ip6tablesAbs
}

// iptablesRun and iptablesCheck are the two seams through which every iptables
// invocation flows. iptablesRun runs a mutating rule command (returns combined
// output + error); iptablesCheck runs a rule-existence probe (returns bool).
// They are package-level vars so tests can fake command execution and assert the
// exact argument vectors abox issues, without requiring root or a real iptables.
// Production wires them to safeCommand (explicit root creds + minimal env).
var (
	iptablesRun = func(args ...string) ([]byte, error) {
		cmd, err := safeCommand(iptablesPath(), args...)
		if err != nil {
			return nil, err
		}
		return cmd.CombinedOutput()
	}
	iptablesCheck = func(args ...string) bool {
		cmd, err := safeCommand(iptablesPath(), args...)
		if err != nil {
			return false
		}
		return cmd.Run() == nil
	}
	// iptablesList runs an `iptables -S <chain>` listing and returns stdout. It is
	// the seam the flush routines use to enumerate existing rules for a bridge.
	iptablesList = func(args ...string) ([]byte, error) {
		cmd, err := safeCommand(iptablesPath(), args...)
		if err != nil {
			return nil, err
		}
		return cmd.Output()
	}
)

// ip6tablesRun / ip6tablesCheck / ip6tablesList are the IPv6 counterparts of the
// iptables seams above, used to install the IPv6 default-deny chains. They are
// package-level vars so tests can fake them independently of the IPv4 seams.
var (
	ip6tablesRun = func(args ...string) ([]byte, error) {
		cmd, err := safeCommand(ip6tablesPath(), args...)
		if err != nil {
			return nil, err
		}
		return cmd.CombinedOutput()
	}
	ip6tablesCheck = func(args ...string) bool {
		cmd, err := safeCommand(ip6tablesPath(), args...)
		if err != nil {
			return false
		}
		return cmd.Run() == nil
	}
	ip6tablesList = func(args ...string) ([]byte, error) {
		cmd, err := safeCommand(ip6tablesPath(), args...)
		if err != nil {
			return nil, err
		}
		return cmd.Output()
	}
)

// ruleExists reports whether the given iptables rule exists. Callers pass the
// full argument list including the `-C` check verb (and `-t <table>` if needed).
func ruleExists(args ...string) bool {
	return iptablesCheck(args...)
}

// ruleTargetsBridge reports whether an `iptables -S` output line targets exactly
// the given bridge as the input interface (`-i <bridge>` as a whole field).
// A substring check would let a prefix bridge (abox-dev) match abox-dev2.
func ruleTargetsBridge(line, bridge string) bool {
	fields := strings.Fields(line)
	for i, f := range fields {
		if f == "-i" && i+1 < len(fields) {
			return fields[i+1] == bridge
		}
	}
	return false
}

// EgressServer implements the gRPC Egress service.
type EgressServer struct {
	rpc.UnimplementedEgressServer
	allowedUID int
}

// Ping handles the ping operation (health check).
func (s *EgressServer) Ping(ctx context.Context, req *rpc.Empty) (*rpc.StringMsg, error) {
	return pingReply(), nil
}

// Shutdown gracefully terminates the helper process.
// GracefulStop causes server.Serve() to return, which lets deferred cleanup
// (socket removal) in RunHelper execute naturally.
func (s *EgressServer) Shutdown(ctx context.Context, req *rpc.Empty) (*rpc.Empty, error) {
	shutdownServerAsync()
	return &rpc.Empty{}, nil
}

// maxFlushRules is the maximum number of iptables rules to delete in a single
// flush operation. This prevents resource exhaustion if an attacker manages to
// add a large number of rules matching the bridge pattern.
const maxFlushRules = 100

// validatePort validates an egress filter port and returns its string form.
// Ports must be in the abox service range (5353-65535). Filter ports are
// auto-allocated listen ports, never standard low ports, so this floor doubles
// as a sanity bound on the REDIRECT target / INPUT accept ports.
func validatePort(p int32) (string, error) {
	// Use the shared unprivileged-port bound (pfvalidate.ValidatePort, 1024-65535)
	// so the trust-boundary check is identical on every backend. Filter ports are
	// auto-allocated well above 1024 in practice; this is the sanity bound.
	port := int(p)
	if !pfvalidate.ValidatePort(port) {
		return "", fmt.Errorf("port must be between 1024 and 65535, got: %d", port)
	}
	return strconv.Itoa(port), nil
}

// validateGuestPort validates the guest-facing DNS port (the REDIRECT match
// dport, normally 53). It is only ever used as a match dport, never as a bind
// target, so the full 1-65535 range is allowed.
func validateGuestPort(p int32) (string, error) {
	port := int(p)
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("guest DNS port must be between 1 and 65535, got: %d", port)
	}
	return strconv.Itoa(port), nil
}

// validateGateway validates the bridge gateway address as a strict IPv4 dotted
// quad before it is ever placed into an iptables `-d` argument. This is a trust
// boundary: an unvalidated value could carry a hostname (which `iptables -d`
// would DNS-resolve at rule-install time) or otherwise unexpected input.
func validateGateway(gw string) (string, error) {
	if err := validation.ValidateIPv4(gw); err != nil {
		return "", err
	}
	return gw, nil
}

// ruleParams holds the resolved, validated egress rule parameters for a bridge.
// It is the helper's view of a backend.EgressPolicy: the single description of
// what the helper installs/flushes/verifies for a bridge. Gateway ICMP is always
// part of the managed set (gateway ping is a diagnostic), so it is not
// represented as a flag. Guests are statically addressed via cloud-init, so there
// is no DHCP rule.
type ruleParams struct {
	bridge   string
	guestDNS string // guest-facing DNS port REDIRECTed to dnsPort (e.g. "53")
	dnsPort  string // dnsfilter listen port
	httpPort string // httpfilter listen port
	gateway  string // bridge gateway IPv4; pins the HTTP/ICMP INPUT accepts (empty = unpinned)
}

// resolveRules validates an EgressReq (a trust boundary: every field is bounded
// even though the policy originates in-process) and returns the rule params.
//
// When lenient is true (teardown), out-of-range ports (including the guest DNS
// port) are dropped from the match set rather than failing the flush: a teardown
// of an instance that never fully started may carry zero/low ports, and we still
// want to flush whatever abox did install.
func resolveRules(req *rpc.EgressReq, lenient bool) (*ruleParams, error) {
	if err := ValidateBridgeName(req.Bridge); err != nil {
		return nil, err
	}
	r := &ruleParams{bridge: req.Bridge}

	if lenient {
		// Drop an out-of-range guest DNS port rather than guessing a default: an
		// instance that never fully started installed no NAT REDIRECT, so an empty
		// guestDNS correctly skips the NAT flush (see flushNATRules). Guessing a
		// fixed port could orphan a real redirect on a non-standard guest DNS port.
		if s, err := validateGuestPort(req.GuestDnsPort); err == nil {
			r.guestDNS = s
		}
		if s, err := validatePort(req.DnsPort); err == nil {
			r.dnsPort = s
		}
		if s, err := validatePort(req.HttpPort); err == nil {
			r.httpPort = s
		}
		// A malformed/empty gateway on teardown is dropped from the match set
		// (the accept without -d still matches for deletion); never fail a flush.
		if s, err := validateGateway(req.Gateway); err == nil {
			r.gateway = s
		}
		return r, nil
	}

	dnsStr, err := validatePort(req.DnsPort)
	if err != nil {
		return nil, fmt.Errorf("invalid dns_port: %w", err)
	}
	httpStr, err := validatePort(req.HttpPort)
	if err != nil {
		return nil, fmt.Errorf("invalid http_port: %w", err)
	}
	guestStr, err := validateGuestPort(req.GuestDnsPort)
	if err != nil {
		return nil, fmt.Errorf("invalid guest_dns_port: %w", err)
	}
	// The gateway is REQUIRED on Apply: it pins the HTTP/ICMP accepts to the
	// gateway destination. Hard-fail rather than install an under-scoped accept
	// (an old client that does not set it surfaces here during a rolling upgrade).
	gwStr, err := validateGateway(req.Gateway)
	if err != nil {
		return nil, fmt.Errorf("invalid gateway: %w", err)
	}
	r.guestDNS = guestStr
	r.dnsPort = dnsStr
	r.httpPort = httpStr
	r.gateway = gwStr
	return r, nil
}

// natRedirectArgs builds the iptables args for the NAT PREROUTING REDIRECT rule
// that relocates guest DNS (the guest-facing port) to the dnsfilter port.
// verb is -A/-C/-D.
func natRedirectArgs(verb, bridge, proto, guestPort, toPort string) []string {
	return []string{
		"-w", "-t", "nat", verb, "PREROUTING",
		"-i", bridge, "-p", proto, flagDport, guestPort,
		"-j", "REDIRECT", "--to-port", toPort,
	}
}

// Dedicated per-bridge chains.
//
// Everything abox installs for a bridge, apart from the NAT REDIRECT, lives in
// chains of its own, each reached by one `-i <bridge>` jump from a built-in
// chain. A bare DROP appended to the bottom of INPUT is unreachable on any host
// with an earlier broad accept (ufw/firewalld/docker commonly add
// `-A INPUT ... -j ACCEPT`), and the rule still "exists", so a naive Verify
// passes. A dedicated chain is reached from the top of its parent, and teardown
// removes the whole chain rather than pattern-matching individual rules that
// could collide with an operator's own.
//
// There are four chains per bridge and address family:
//
//   - filter INPUT (ABOX-): accepts what the guest may send to the host (the
//     filter ports and gateway ICMP, IPv4 only) and drops the rest.
//   - filter FORWARD (ABOXF-): drops everything the guest sends beyond the host.
//   - mangle INPUT (ABOXM-) and mangle FORWARD (ABOXMF-): the same two denies
//     again, position-independent.
//
// Why the mangle copies: the filter jumps are inserted at the top of INPUT and
// FORWARD, but nothing keeps them there. libvirtd re-inserts its own jumps
// above them when it restarts or instantiates an nwfilter, and firewall front
// ends reload their rules. A rule that ends up ahead of the jump and accepts
// the bridge's traffic would bypass the filter-table DROP. Every packet
// traverses mangle INPUT / FORWARD before the filter chain of the same hook,
// and a DROP there is final, so no rule in filter INPUT or FORWARD, wherever it
// sits, can let guest traffic past it. The mangle chains RETURN what the guest
// is allowed to send and DROP the rest; RETURN hands the packet on to the
// filter table, where the filter chains still ACCEPT it (needed on hosts whose
// INPUT policy is drop, such as with UFW).
//
// What this does not cover: a rule another program puts ahead of the jump
// inside mangle INPUT or FORWARD itself. libvirt, Docker and UFW in its default
// configuration do not write there. A firewall that flushes the mangle table
// removes the jump, which Verify reports.
//
// The lifecycle of a chain (create, fill, jump, check, remove) is
// internal/iptables; this file says which chains exist and what is in them.

// iptables built-in chain, table and target names.
const (
	chainINPUT   = "INPUT"
	chainFORWARD = "FORWARD"
	tableMangle  = "mangle"
	targetACCEPT = "ACCEPT"
	targetRETURN = "RETURN"
	targetDROP   = "DROP"
	flagDport    = "--dport"
)

// Chain-name prefixes. They are distinct so the four chains of one bridge never
// collide and a listing shows which is which. The longest, 7 chars, plus the 16
// hex chars of the name is within iptables' 29-char chain-name limit.
const (
	chainPrefix          = "ABOX-"
	fwdChainPrefix       = "ABOXF-"
	mangleChainPrefix    = "ABOXM-"
	mangleFwdChainPrefix = "ABOXMF-"
)

// chainSpec describes one of abox's per-bridge chains: the table it is in
// (empty for filter), its name prefix, and the built-in chain its jump is in.
type chainSpec struct {
	table  string
	prefix string
	parent string
}

var (
	inputChain         = chainSpec{prefix: chainPrefix, parent: chainINPUT}
	forwardChain       = chainSpec{prefix: fwdChainPrefix, parent: chainFORWARD}
	mangleInputChain   = chainSpec{table: tableMangle, prefix: mangleChainPrefix, parent: chainINPUT}
	mangleForwardChain = chainSpec{table: tableMangle, prefix: mangleFwdChainPrefix, parent: chainFORWARD}

	// bridgeChains is every chain of a bridge, in the order they are built and
	// removed: the filter chains first, so that by the time a mangle chain
	// starts dropping, the filter chain that accepts what it returns exists.
	bridgeChains = []chainSpec{inputChain, forwardChain, mangleInputChain, mangleForwardChain}
)

// name returns the chain's name for a bridge: the prefix plus 16 hex chars of
// the sha256 of the bridge name. A hash rather than the bridge name itself
// keeps the result within the chain-name limit whatever the bridge is called,
// and avoids any character-set concerns. The same hash is used for all four
// chains of a bridge; the prefixes tell them apart.
func (c chainSpec) name(bridge string) string {
	sum := sha256.Sum256([]byte(bridge))
	return c.prefix + hex.EncodeToString(sum[:8])
}

// on returns the chain for a bridge, in the form internal/iptables works on.
func (c chainSpec) on(bridge string) iptables.Chain {
	return iptables.Chain{Table: c.table, Name: c.name(bridge), Parent: c.parent, Iface: bridge}
}

// chainRules returns, in order, the rules of one of a bridge's chains, each
// without the leading verb and chain name.
//
// Every chain starts by passing conntrack ESTABLISHED,RELATED traffic, so that
// replies to connections the host opened into the guest (notably SSH) survive,
// and ends in DROP. "Passing" is ACCEPT in the filter table and RETURN in
// mangle, which hands the packet on to the filter table.
//
// Only the IPv4 INPUT chains pass anything else: the dnsfilter port (udp and
// tcp), the httpfilter port and ICMP. The DNS rules carry no -d, because the
// NAT REDIRECT has already rewritten the destination by the time INPUT sees the
// packet. HTTP and ICMP are addressed to the gateway directly and are pinned to
// it, so the port cannot be reached on any other host address. Guests are
// statically addressed via cloud-init, so there is no DHCP rule, and abox has
// no IPv6 use case, so the IPv6 chains are a pure deny.
func chainRules(c chainSpec, r *ruleParams, v6 bool) [][]string {
	pass := targetACCEPT
	if c.table == tableMangle {
		pass = targetRETURN
	}
	rules := [][]string{{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", pass}}
	if c.parent == chainINPUT && !v6 {
		toGateway := func(rule ...string) []string {
			// The gateway is required on Apply; a lenient (teardown) resolve may
			// leave it empty, and no rules are built from that.
			if r.gateway == "" {
				return rule
			}
			return append([]string{"-d", r.gateway}, rule...)
		}
		rules = append(rules,
			[]string{"-p", protoUDP, flagDport, r.dnsPort, "-j", pass},
			[]string{"-p", protoTCP, flagDport, r.dnsPort, "-j", pass},
			toGateway("-p", protoTCP, flagDport, r.httpPort, "-j", pass),
			toGateway("-p", "icmp", "-j", pass),
		)
	}
	return append(rules, []string{"-j", targetDROP})
}

// The command seams are package variables that tests replace, so a family is
// assembled at call time rather than once.
func familyV4() iptables.Family {
	return iptables.Family{Name: "iptables", Run: iptablesRun, Check: iptablesCheck, List: iptablesList}
}

func familyV6() iptables.Family {
	return iptables.Family{Name: "ip6tables", Run: ip6tablesRun, Check: ip6tablesCheck, List: ip6tablesList}
}

// buildChains installs all of a bridge's chains for one address family.
func buildChains(f iptables.Family, r *ruleParams, v6 bool) error {
	for _, c := range bridgeChains {
		if err := f.Build(c.on(r.bridge), chainRules(c, r, v6)); err != nil {
			return err
		}
	}
	return nil
}

// chainsApplied reports whether all of a bridge's chains are complete for one
// address family: each jump and every rule.
//
// Where a jump sits in its parent chain is not checked: the mangle chains drop
// disallowed guest traffic before the filter table sees it, so a rule ahead of
// a filter-table jump cannot let it through.
func chainsApplied(f iptables.Family, r *ruleParams, v6 bool) bool {
	for _, c := range bridgeChains {
		if !f.Applied(c.on(r.bridge), chainRules(c, r, v6)) {
			return false
		}
	}
	return true
}

// flushChains removes all of a bridge's chains for one address family, and the
// jumps to them. Missing jumps and chains count as done. Every chain is
// attempted; the errors are joined so a teardown learns what survived.
//
// Because all of abox's rules live inside its own chains, never spliced into a
// built-in one, teardown deletes whole objects and can never remove an
// operator's rule, even one that happens to be `-i <bridge> ... -j DROP`.
func flushChains(f iptables.Family, bridge string) error {
	var errs []error
	for _, c := range bridgeChains {
		truncated, err := f.Remove(c.on(bridge), maxFlushRules)
		if truncated {
			logging.Audit("privilege-helper.flush", "warning", "excessive jumps for bridge, truncating",
				"family", f.Name, "chain", c.name(bridge), "bridge", bridge, "limit", maxFlushRules)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Apply installs the host-side egress enforcement for a bridge (idempotent):
//  1. NAT PREROUTING REDIRECT of guest DNS (the guest-facing port) to the
//     dnsfilter port (udp+tcp).
//  2. The bridge's four dedicated chains (see "Dedicated per-bridge chains"
//     above and chainRules): the INPUT accepts and default-deny, the FORWARD
//     default-deny, and the mangle-table copy of both.
//  3. The same chains for IPv6, as a pure deny (see egress_ipv6_linux.go).
//
// Why the host must enforce this: all abox networks are host-only (no uplink),
// so the topology already blocks guest->internet, but a guest can still reach
// the HOST on non-filter ports.
//
// Safety: the chains are entered only for `-i <bridge>` traffic and pass
// ESTABLISHED/DNS/HTTP/ICMP before the DROP, so guest->host keeps working. They
// never affect other interfaces or libvirt's dnsmasq.
//
// The permitted set is driven entirely by the request (see backend.EgressPolicy),
// so the iptables and nwfilter halves cannot drift.
//
// If the full desired rule set is already present, Apply is a no-op so repeated
// applies (e.g. the start + secure phases of `abox up`) neither churn rules nor
// momentarily drop the live REDIRECT. Otherwise the chains are (re)created and
// their contents rebuilt cleanly; on any failure all rules for the bridge are
// flushed so no partial state is left behind.
func (s *EgressServer) Apply(ctx context.Context, req *rpc.EgressReq) (*rpc.Empty, error) {
	if err := authorizeBridge(s.allowedUID, req, egressApply); err != nil {
		return nil, err
	}
	r, err := resolveRules(req, false)
	if err != nil {
		return nil, err
	}

	// Idempotency: if the complete desired rule set is already in force, do
	// nothing (avoids re-flushing and a transient gap on a running guest).
	if s.alreadyApplied(r) {
		return &rpc.Empty{}, nil
	}
	rollback := func() {
		_ = s.flushNATRules(r)
		_ = flushChains(familyV4(), r.bridge)
		_ = s.flushV6Chains(r)
	}
	// Clear any stale rules for this bridge first (e.g. a filter restarted on a
	// different port). Best-effort: a stale-clear failure here is not fatal to a
	// fresh apply, so the flush errors are intentionally ignored (unlike Remove).
	rollback()

	// NAT PREROUTING REDIRECT guestDNS -> dnsfilter port, for udp and tcp.
	for _, proto := range []string{protoUDP, protoTCP} {
		if err := s.addNATRedirect(r, proto); err != nil {
			rollback()
			return nil, err
		}
	}

	// The four per-bridge chains: the INPUT accepts and default-deny, the
	// FORWARD default-deny, and the mangle-table copy of both.
	//
	// The FORWARD deny is defense-in-depth. All abox networks are host-only (no
	// uplink); the host originates all egress on the guest's behalf and nothing
	// the guest sends is ever forwarded or masqueraded: DNS terminates at the
	// gateway dnsfilter (REDIRECT->INPUT), HTTP/HTTPS at the host proxy
	// (guest->gateway INPUT), abox forward uses SSH tunnels (not DNAT), mount
	// uses sshfs. For libvirt the nwfilter remains an additional independent
	// guest->internet default-deny.
	if err := buildChains(familyV4(), r, false); err != nil {
		rollback()
		return nil, err
	}

	// IPv6 default-deny: the IPv4 rules above are blind to IPv6, so install
	// the ip6tables INPUT/FORWARD default-deny too. Fails closed if IPv6 is live
	// on the host but ip6tables is unavailable.
	if err := s.ensureIPv6Denied(r); err != nil {
		rollback()
		return nil, err
	}

	return &rpc.Empty{}, nil
}

// Verify reports whether the complete egress rule set described by the request
// is currently in force for the bridge (drift detection for doctor).
func (s *EgressServer) Verify(ctx context.Context, req *rpc.EgressReq) (*rpc.BoolMsg, error) {
	// Verify gets the same legacy leniency as Remove: it only reads rule state,
	// and doctor must stay able to inspect a legacy-named (pre-multi-user) instance.
	if err := authorizeBridge(s.allowedUID, req, egressVerify); err != nil {
		return nil, err
	}
	r, err := resolveRules(req, false)
	if err != nil {
		return nil, err
	}
	return &rpc.BoolMsg{Ok: s.alreadyApplied(r)}, nil
}

// alreadyApplied reports whether the complete desired egress rule set is present
// for the bridge (used to make Apply an idempotent no-op and to back Verify):
// the NAT REDIRECT (udp+tcp), all four IPv4 chains, and the IPv6 chains.
func (s *EgressServer) alreadyApplied(r *ruleParams) bool {
	return ruleExists(natRedirectArgs("-C", r.bridge, protoUDP, r.guestDNS, r.dnsPort)...) &&
		ruleExists(natRedirectArgs("-C", r.bridge, protoTCP, r.guestDNS, r.dnsPort)...) &&
		chainsApplied(familyV4(), r, false) &&
		s.ipv6Applied(r)
}

// addNATRedirect adds and verifies a NAT PREROUTING REDIRECT rule that relocates
// guest traffic to the guest-facing DNS port onto the dnsfilter port.
func (s *EgressServer) addNATRedirect(r *ruleParams, proto string) error {
	if output, err := iptablesRun(natRedirectArgs("-A", r.bridge, proto, r.guestDNS, r.dnsPort)...); err != nil {
		return fmt.Errorf("iptables NAT failed: %s: %w", string(output), err)
	}
	if !ruleExists(natRedirectArgs("-C", r.bridge, proto, r.guestDNS, r.dnsPort)...) {
		return errors.New("iptables NAT rule verification failed: rule not found after add")
	}
	return nil
}

// Remove flushes the host-side egress rules for a bridge (idempotent). The
// request's ports scope the flush to abox's own rules.
func (s *EgressServer) Remove(ctx context.Context, req *rpc.EgressReq) (*rpc.Empty, error) {
	if err := authorizeBridge(s.allowedUID, req, egressRemove); err != nil {
		return nil, err
	}
	// Lenient: a teardown of an instance that never fully started may carry
	// zero/low ports; flush whatever abox installed rather than failing.
	r, err := resolveRules(req, true)
	if err != nil {
		return nil, err
	}

	// Surface flush failures so the teardown caller learns that stale host rules
	// may have survived (unlike Apply, where stale-clearing is best-effort).
	if err := errors.Join(s.flushNATRules(r), flushChains(familyV4(), r.bridge), s.flushV6Chains(r)); err != nil {
		return nil, err
	}

	return &rpc.Empty{}, nil
}

// flushNATRules removes the NAT PREROUTING REDIRECT rules abox installed for a
// bridge (matched by the guest-facing DNS dport + REDIRECT target).
//
// Security note: This function parses iptables -S output using strings.Fields().
// This is safe because:
//  1. The bridge name is validated before reaching this function (alphanumeric + hyphen only)
//  2. iptables -S output format is predictable: "-A CHAIN -i IFACE -p PROTO ..." with
//     space-separated fields. No shell interpretation occurs.
//  3. We match only lines containing our validated bridge name and specific rule patterns.
//  4. The parsed fields are passed directly to exec.Command without shell expansion.
//
// Returns an error if listing fails or any delete fails, so a teardown
// (Remove) can report that stale rules may have survived. Apply ignores this
// (its pre-flush is best-effort stale-clearing).
func (s *EgressServer) flushNATRules(r *ruleParams) error {
	// A teardown that carries no valid guest DNS port (an instance that never
	// fully started) installed no REDIRECT, so there is nothing to flush; bail
	// before matching, since an empty guestDNS would not target a real rule.
	if r.guestDNS == "" {
		return nil
	}

	output, err := iptablesList("-w", "-t", "nat", "-S", "PREROUTING")
	if err != nil {
		return fmt.Errorf("listing NAT PREROUTING rules: %w", err)
	}

	var rulesToDelete []string
	for line := range strings.SplitSeq(string(output), "\n") {
		if natRuleIsAbox(line, r) {
			rulesToDelete = append(rulesToDelete, line)
			if len(rulesToDelete) >= maxFlushRules {
				logging.Audit("privilege-helper.flush", "warning", "excessive NAT rules for bridge, truncating", "bridge", r.bridge, "limit", maxFlushRules)
				break
			}
		}
	}

	var failed int
	for _, rule := range slices.Backward(rulesToDelete) {
		rule = strings.TrimPrefix(rule, "-A ")
		args := []string{"-w", "-t", "nat", "-D"}
		// strings.Fields safely splits on whitespace; iptables -S output contains
		// no quoted strings or special characters that would affect parsing
		args = append(args, strings.Fields(rule)...)
		if _, err := iptablesRun(args...); err != nil {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("failed to delete %d of %d NAT rule(s) for bridge %s", failed, len(rulesToDelete), r.bridge)
	}
	return nil
}

// natRuleIsAbox reports whether an `iptables -t nat -S PREROUTING` line is the
// REDIRECT rule abox installed for the bridge. Matches like:
//
//	-A PREROUTING -i ab-xxx -p udp -m udp --dport 53 -j REDIRECT --to-ports 34711
//
// The bridge is matched as a whole field so a prefix bridge (abox-dev) does not
// also match abox-dev2. The guest DNS dport is matched as a whole field (trailing
// space) so "--dport 53" does not also match "--dport 5353". The dport + REDIRECT scopes the match to abox's own redirect
// rules, while still catching a stale redirect to a now-defunct dnsfilter port.
func natRuleIsAbox(line string, r *ruleParams) bool {
	return ruleTargetsBridge(line, r.bridge) &&
		strings.Contains(line, "--dport "+r.guestDNS+" ") &&
		strings.Contains(line, "-j REDIRECT")
}
