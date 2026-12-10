package doctor

import (
	"errors"
	"fmt"
	"os"

	"github.com/sandialabs/abox/internal/allowlist"
	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/dnsfilter"
	"github.com/sandialabs/abox/internal/errhint"
	"github.com/sandialabs/abox/internal/httpfilter"
	"github.com/sandialabs/abox/internal/rpc"
)

// filterChecker checks a filter service and returns a CheckResult.
type filterChecker struct {
	filterName string
	socketPath string
	port       int
	instName   string
	dial       func() (filterClient, func(), error) // returns client, cleanup func, error
}

// filterClient is the minimal interface for filter status checking.
type filterClient interface {
	GetMode() string
	Close() error
}

type dnsClientWrapper struct {
	client *dnsfilter.Client
	mode   string
}

func (w *dnsClientWrapper) GetMode() string { return w.mode }
func (w *dnsClientWrapper) Close() error    { return w.client.Close() }

type httpClientWrapper struct {
	client *httpfilter.Client
	mode   string
}

func (w *httpClientWrapper) GetMode() string { return w.mode }
func (w *httpClientWrapper) Close() error    { return w.client.Close() }

func (c *filterChecker) check() CheckResult {
	result := CheckResult{Name: c.filterName + " filter running"}

	// Check if socket exists
	if _, err := os.Stat(c.socketPath); os.IsNotExist(err) {
		result.Passed = false
		result.Details = "socket not found: " + c.socketPath
		result.Hint = fmt.Sprintf("Try 'abox start %s' to restart filters", c.instName)
		return result
	}

	// Try to connect and get status
	client, cleanup, err := c.dial()
	if err != nil {
		result.Passed = false
		result.Details = fmt.Sprintf("cannot connect: %s", err)
		result.Hint = fmt.Sprintf("Try 'abox start %s' to restart filters", c.instName)
		return result
	}
	defer cleanup()

	// Note: We already called Status inside the dial func to get the mode
	result.Passed = true
	result.Details = fmt.Sprintf("mode: %s, port: %d", client.GetMode(), c.port)
	return result
}

// checkDNSFilterGeneric checks the DNS filter using the generic checker. It
// also returns the port the daemon reports actually listening on (0 when the
// status RPC failed) so the consistency check can compare it to the config,
// and the live filter mode ("" when the RPC failed) for the allowlist check.
func checkDNSFilterGeneric(name string, paths *config.Paths, port int) (CheckResult, int, string) {
	var livePort int
	var liveMode string
	checker := &filterChecker{
		filterName: "DNS",
		socketPath: paths.DNSSocket,
		port:       port,
		instName:   name,
		dial: func() (filterClient, func(), error) {
			client, err := dnsfilter.Dial(paths.DNSSocket)
			if err != nil {
				return nil, nil, err
			}
			ctx, cancel := dnsfilter.ClientContext()
			status, err := client.Client().Status(ctx, &rpc.Empty{})
			if err != nil {
				cancel()
				_ = client.Close()
				return nil, nil, err
			}
			livePort = int(status.DnsPort)
			liveMode = status.Mode
			cleanup := func() {
				cancel()
				_ = client.Close()
			}
			return &dnsClientWrapper{client: client, mode: status.Mode}, cleanup, nil
		},
	}
	return checker.check(), livePort, liveMode
}

// checkHTTPFilterGeneric checks the HTTP filter using the generic checker. It
// also returns the port the daemon reports actually listening on (0 when the
// status RPC failed) so the consistency check and host probe can use the live
// port rather than the possibly-drifted configured one.
func checkHTTPFilterGeneric(name string, paths *config.Paths, port int) (CheckResult, int) {
	var livePort int
	checker := &filterChecker{
		filterName: "HTTP",
		socketPath: paths.HTTPSocket,
		port:       port,
		instName:   name,
		dial: func() (filterClient, func(), error) {
			client, err := httpfilter.Dial(paths.HTTPSocket)
			if err != nil {
				return nil, nil, err
			}
			ctx, cancel := httpfilter.ClientContext()
			status, err := client.Client().Status(ctx, &rpc.Empty{})
			if err != nil {
				cancel()
				_ = client.Close()
				return nil, nil, err
			}
			livePort = int(status.HttpPort)
			cleanup := func() {
				cancel()
				_ = client.Close()
			}
			return &httpClientWrapper{client: client, mode: status.Mode}, cleanup, nil
		},
	}
	return checker.check(), livePort
}

// CountResults tallies the result grades from a slice of check results, using
// the same precedence as rendering (see kind). Warnings are advisory: they are
// not failures and do not affect the exit code.
func CountResults(results []CheckResult) (passed, failed, warned, skipped int) {
	for _, r := range results {
		switch kind(r) {
		case kindSkip:
			skipped++
		case kindPass:
			passed++
		case kindWarn:
			warned++
		case kindFail:
			failed++
		}
	}
	return
}

// checkDNSConsistency cross-checks the dnsfilter daemon's PID file against the
// socket/RPC outcome and the configured port against the port the daemon says
// it is listening on. Catches the states the socket check alone cannot: a hung
// daemon (PID alive, RPC dead), a stale PID file (RPC alive, PID dead), and
// port drift after the daemon auto-allocated a different port than the config
// records (guest DNS redirects then point at the wrong port).
func checkDNSConsistency(st *runState) CheckResult {
	return checkFilterConsistency(CheckNameDNSConsistency, "dnsfilter", st.name,
		st.paths.DNSPIDFile, st.paths.DNSServiceLog, st.dnsResult, st.dnsLivePort, st.inst.DNS.Port)
}

// checkHTTPConsistency is checkDNSConsistency for the httpfilter daemon.
func checkHTTPConsistency(st *runState) CheckResult {
	return checkFilterConsistency(CheckNameHTTPConsistency, "httpfilter", st.name,
		st.paths.HTTPPIDFile, st.paths.HTTPServiceLog, st.httpResult, st.httpLivePort, st.inst.HTTP.Port)
}

// checkAllowlistNotEmpty warns when an actively-filtering instance has an
// empty allowlist — every domain except the healthcheck is then blocked, which
// users routinely mistake for a broken filter (the top documented complaint).
func checkAllowlistNotEmpty(st *runState) CheckResult {
	if kind(st.dnsResult) != kindPass {
		return CheckResult{Name: CheckNameAllowlist, Skipped: true, Details: "DNS filter not running"}
	}
	set, err := allowlist.LoadDomainSet(st.paths.Allowlist)
	return allowlistResult(st.name, st.dnsMode, set, err)
}

// allowlistResult grades the allowlist contents against the live filter mode.
// Pure for testability.
func allowlistResult(instName, mode string, set map[string]bool, err error) CheckResult {
	result := CheckResult{Name: CheckNameAllowlist}
	switch {
	case mode != allowlist.ModeActive:
		// Passive mode allows everything; an empty allowlist is harmless there.
		result.Skipped = true
		result.Details = "filter in " + mode + " mode"
	case err != nil:
		result.Warn = true
		result.Details = "cannot read allowlist: " + err.Error()
		result.Hint = errHintOf(err)
	case len(set) == 0:
		result.Warn = true
		result.Details = "allowlist is empty — the active filter blocks every domain except the healthcheck"
		result.Hint = "add domains with 'abox allowlist add " + instName + " <domain>', or discover them in passive mode ('abox net filter " + instName + " passive')"
	default:
		result.Passed = true
		result.Details = fmt.Sprintf("%d domain(s)", len(set))
	}
	return result
}

func checkFilterConsistency(checkName, procName, instName, pidFile, serviceLog string, rpcResult CheckResult, livePort, configPort int) CheckResult {
	result := CheckResult{Name: checkName}

	pidAlive, supported := filterPIDAlive(procName, pidFile)
	if !supported {
		result.Skipped = true
		result.Details = "PID checks unsupported on this platform"
		return result
	}
	rpcAlive := rpcResult.Passed

	switch {
	case pidAlive && rpcAlive:
		if livePort != 0 && configPort != 0 && livePort != configPort {
			result.Details = fmt.Sprintf("daemon is listening on port %d but the config records %d", livePort, configPort)
			result.Hint = fmt.Sprintf("restart the filters with 'abox start %s'; see %s", instName, serviceLog)
			return result
		}
		result.Passed = true
		return result
	case pidAlive && !rpcAlive:
		result.Details = "daemon process is alive but its RPC socket is unresponsive"
		result.Hint = fmt.Sprintf("the daemon may be hung; restart with 'abox start %s' and check %s", instName, serviceLog)
		return result
	case !pidAlive && rpcAlive:
		result.Warn = true
		result.Details = "daemon answers RPC but its PID file is stale or missing"
		result.Hint = fmt.Sprintf("harmless for traffic, but 'abox stop %s' may not find the process; restart to re-sync", instName)
		return result
	default:
		// Fully dead: the "<filter> filter running" check above already failed
		// with the actionable hint, so there is no cross-check left to report.
		result.Skipped = true
		result.Details = "daemon not running"
		return result
	}
}

// detailVMNotRunning is the shared skip detail for checks that only apply to
// a running VM (egress enforcement, host-side filter probes).
const detailVMNotRunning = "VM not running"

// errHintOf returns the remediation hint an errhint.ErrHint in err's chain
// carries, or "". ErrHint.Error() deliberately omits the hint, so a check that
// renders err.Error() into Details must recover the hint separately or the
// origin's remediation is silently dropped. Checks that attach their own hint
// keep it — check-authored hints carry instance context the origin lacks —
// so this is consulted only where the check has no hint of its own.
func errHintOf(err error) string {
	if he, ok := errors.AsType[*errhint.ErrHint](err); ok {
		return he.Hint
	}
	return ""
}

// CheckID identifies a check for diagram mapping.
type CheckID string

const (
	CheckConfig       CheckID = "config"
	CheckVM           CheckID = "vm"
	CheckBridge       CheckID = "bridge"
	CheckVMIP         CheckID = "vmip"
	CheckHostDisk     CheckID = "hostdisk"
	CheckDNSFilter    CheckID = "dnsfilter"
	CheckHTTPFilter   CheckID = "httpfilter"
	CheckDNSUpstream  CheckID = "dnsupstream"
	CheckSSH          CheckID = "ssh"
	CheckGateway      CheckID = "gateway"
	CheckDNSResolve   CheckID = "dnsresolve"
	CheckHTTPProxy    CheckID = "httpproxy"
	CheckGuestDisk    CheckID = "guestdisk"
	CheckProxyEnv     CheckID = "proxyenv"
	CheckDNSConfig    CheckID = "dnsconfig"
	CheckHTTPUpstream CheckID = "httpupstream"
	CheckEgress       CheckID = "egress"
	CheckNames        CheckID = "names"
)

// User-visible check names. These appear in CLI output and TUI.
const (
	CheckNameConfig       = "Instance configuration valid"
	CheckNameVMRunning    = "VM running"
	CheckNameBridge       = "Network bridge active"
	CheckNameVMIP         = "VM IP address"
	CheckNameHostDisk     = "Host disk space"
	CheckNameDNSFilter    = "DNS filter running"
	CheckNameHTTPFilter   = "HTTP filter running"
	CheckNameDNSUpstream  = "DNS upstream reachable"
	CheckNameSSH          = "SSH connection"
	CheckNameGateway      = "Gateway reachable"
	CheckNameDNSResolve   = "DNS resolution working"
	CheckNameHTTPProxy    = "HTTP proxy reachable"
	CheckNameGuestDisk    = "Guest disk space"
	CheckNameProxyEnv     = "Proxy environment variables"
	CheckNameDNSConfig    = "DNS configuration"
	CheckNameHTTPUpstream = "HTTP upstream reachable"
	CheckNameNames        = "Resource names (multi-user safe)"
	// The two egress checks share the diagram's egress slot, which keeps the
	// worse of their results (see updateDiagramStateByID).
	CheckNameEgressDefined  = "Egress filter defined"
	CheckNameEgressEnforced = "Egress enforcement active"

	// Checks below have no CheckID: they render in output and the summary but
	// have no box in the TUI architecture diagram (updateDiagramStateByName
	// ignores unknown names). Backend diagnostics (backend.Diagnoser) likewise
	// appear by name only.
	CheckNameBackend         = "Backend detection"
	CheckNameDiskLocation    = "Disk location"
	CheckNameRequiredTools   = "Required tools"
	CheckNamePrivHelper      = "Privilege helper"
	CheckNameHelperVersion   = "Helper version"
	CheckNameSubnetUnique    = "Subnet uniqueness"
	CheckNameDNSConsistency  = "DNS filter consistency"
	CheckNameHTTPConsistency = "HTTP filter consistency"
	CheckNameAllowlist       = "Allowlist populated"
	CheckNameHostDNSProbe    = "DNS filter answers from host"
	CheckNameHostHTTPProbe   = "HTTP filter answers from host"
)

// checkNameToID maps result names to check IDs.
var checkNameToID = map[string]CheckID{
	CheckNameConfig:         CheckConfig,
	CheckNameVMRunning:      CheckVM,
	CheckNameBridge:         CheckBridge,
	CheckNameVMIP:           CheckVMIP,
	CheckNameHostDisk:       CheckHostDisk,
	CheckNameDNSFilter:      CheckDNSFilter,
	CheckNameHTTPFilter:     CheckHTTPFilter,
	CheckNameDNSUpstream:    CheckDNSUpstream,
	CheckNameSSH:            CheckSSH,
	CheckNameGateway:        CheckGateway,
	CheckNameDNSResolve:     CheckDNSResolve,
	CheckNameHTTPProxy:      CheckHTTPProxy,
	CheckNameGuestDisk:      CheckGuestDisk,
	CheckNameProxyEnv:       CheckProxyEnv,
	CheckNameDNSConfig:      CheckDNSConfig,
	CheckNameHTTPUpstream:   CheckHTTPUpstream,
	CheckNameEgressDefined:  CheckEgress,
	CheckNameEgressEnforced: CheckEgress,
	CheckNameNames:          CheckNames,
}

// CheckIDFromName returns the CheckID for a given check result name.
func CheckIDFromName(name string) (CheckID, bool) {
	id, ok := checkNameToID[name]
	return id, ok
}
