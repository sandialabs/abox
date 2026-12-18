// Package doctor provides the doctor command for diagnosing abox instance issues.
package doctor

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/dnsfilter"
	"github.com/sandialabs/abox/internal/httpfilter"
	"github.com/sandialabs/abox/internal/logutil"
	"github.com/sandialabs/abox/internal/sshutil"
	"github.com/sandialabs/abox/internal/sysutil"
	"github.com/sandialabs/abox/pkg/cmd/completion"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"

	"github.com/spf13/cobra"
)

// CheckResult holds the result of a single diagnostic check.
type CheckResult struct {
	Name    string
	Passed  bool
	Details string
	Hint    string
	Skipped bool
	// Warn marks an advisory finding: something worth fixing that does not
	// break the instance (and does not affect the exit code). Only consulted
	// when Passed and Skipped are false — see kind.
	Warn bool
}

// resultKind is the resolved grade of a CheckResult.
type resultKind int

const (
	kindPass resultKind = iota
	kindFail
	kindWarn
	kindSkip
)

// kind resolves a CheckResult's grade with a single precedence (skip > pass >
// warn > fail) so the plain renderer, the TUI, and the summary counts can never
// disagree about what a result means.
func kind(r CheckResult) resultKind {
	switch {
	case r.Skipped:
		return kindSkip
	case r.Passed:
		return kindPass
	case r.Warn:
		return kindWarn
	default:
		return kindFail
	}
}

// minHostDiskSpaceBytes is the minimum recommended free disk space (1GB).
const minHostDiskSpaceBytes = 1024 * 1024 * 1024

// maxGuestDiskUsagePercent is the threshold for guest disk usage warnings.
const maxGuestDiskUsagePercent = 90

const hintCheckCloudInit = "Check cloud-init configuration"

// sshTimeoutOpts are the common SSH options for quick connectivity tests.
var sshTimeoutOpts = sshutil.ConnectTimeoutOptions()

// Options holds the options for the doctor command.
type Options struct {
	Factory *factory.Factory
	Plain   bool
	Name    string
}

// NewCmdDoctor creates a new doctor command.
func NewCmdDoctor(f *factory.Factory, runF func(*Options) error) *cobra.Command {
	opts := &Options{Factory: f}

	cmd := &cobra.Command{
		Use:     "doctor <instance>",
		Aliases: []string{"troubleshoot"},
		Short:   "Run diagnostic checks on an abox instance",
		Long: `Run comprehensive diagnostic checks on an abox instance.

This command performs a series of checks to diagnose connectivity and
configuration issues:

  - Host checks: config, required tools, VM status, network bridge, IP address, disk space
  - Filter services: DNS filter, HTTP filter, and upstream connectivity
  - VM connectivity: SSH connection test
  - In-VM network: gateway, DNS resolution, HTTP proxy, guest config
  - Security: egress filter defined and DNS redirect enforced

By default, displays an interactive TUI with an architecture diagram.
Use --plain for plain text output (automatically enabled when stdout is not a TTY).

Uses the special healthcheck.abox.local domain which always responds
regardless of filter mode or allowlist configuration.

Exits non-zero when any check fails; warnings do not affect the exit code.`,
		Example: `  abox doctor dev                    # Interactive diagnostic TUI
  abox doctor dev --plain            # Plain text output`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completion.Sequence(completion.AllInstances()),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Name = args[0]
			if runF != nil {
				return runF(opts)
			}
			// Use plain mode if explicitly requested or if stdout is not a TTY
			if opts.Plain || !f.IO.IsTerminal() {
				return runDoctor(f, args[0])
			}
			return runDoctorTUI(f, args[0])
		},
	}

	cmd.Flags().BoolVar(&opts.Plain, "plain", false, "Disable TUI, use plain text output")

	return cmd
}

func runDoctor(f *factory.Factory, name string) error {
	w := f.IO.Out
	fmt.Fprintf(w, "Diagnosing instance: %s\n\n", name)

	st := newRunState(f, name)
	var results []CheckResult

	for phase := phaseHost; phase <= lastPhase; phase++ {
		if st.aborted {
			break
		}
		if phase > phaseHost {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "[%s]\n", phaseTitles[phase])
		for _, r := range runPhase(st, phase) {
			printResult(w, r)
			results = append(results, r)
		}
	}

	if failed := printSummary(w, results); failed > 0 {
		// The summary already told the user; signal the failure via exit code.
		return &cmdutil.ErrSilent{}
	}
	return nil
}

func checkInVMDNS(paths *config.Paths, inst *config.Instance, vmIP string, sshWorks bool, dnsResult CheckResult) CheckResult {
	result := CheckResult{Name: CheckNameDNSResolve}
	if !sshWorks || !dnsResult.Passed {
		result.Skipped = true
		return result
	}
	if testDNSResolution(paths, inst.GetUser(), vmIP) {
		result.Passed = true
		return result
	}
	result.Details = fmt.Sprintf("DNS query to %s failed", dnsfilter.HealthcheckDomain)
	if testTCPConnect(paths, inst.GetUser(), vmIP, inst.Gateway, 53) {
		result.Hint = "TCP connection to DNS port 53 works but the DNS query failed - check dnsfilter or " + natRulesDesc
	} else {
		result.Hint = "Cannot establish TCP connection to gateway:53 - check " + filterRulesDesc
	}
	return result
}

func checkInVMHTTP(paths *config.Paths, inst *config.Instance, vmIP string, sshWorks bool, httpResult CheckResult) CheckResult {
	result := CheckResult{Name: CheckNameHTTPProxy}
	if !sshWorks || !httpResult.Passed {
		result.Skipped = true
		return result
	}
	if testHTTPProxy(paths, inst.GetUser(), vmIP, inst.Gateway, inst.HTTP.Port) {
		result.Passed = true
		return result
	}
	result.Details = fmt.Sprintf("HTTP request to %s failed", httpfilter.HealthcheckDomain)
	if testTCPConnect(paths, inst.GetUser(), vmIP, inst.Gateway, inst.HTTP.Port) {
		result.Hint = "TCP connection to HTTP proxy works but proxy not responding correctly - check httpfilter configuration"
	} else {
		result.Hint = fmt.Sprintf("Cannot establish TCP connection to gateway:%d - check %s", inst.HTTP.Port, filterRulesDesc)
	}
	return result
}

// forDisplay returns a copy of r whose free-text fields are safe to render on
// the operator's terminal. Details and hints can carry guest-controlled text
// (e.g. the guest's HTTP_PROXY value), which could otherwise embed escape
// sequences or line breaks to forge a passing result; see logutil.SanitizeLine.
func (r CheckResult) forDisplay() CheckResult {
	r.Name = logutil.SanitizeLine(r.Name)
	r.Details = logutil.SanitizeLine(r.Details)
	r.Hint = logutil.SanitizeLine(r.Hint)
	return r
}

func printResult(w io.Writer, r CheckResult) {
	r = r.forDisplay()
	switch kind(r) {
	case kindSkip:
		fmt.Fprintf(w, "  - %s (skipped)\n", r.Name)
		return
	case kindPass:
		if r.Details != "" {
			fmt.Fprintf(w, "  \u2713 %s (%s)\n", r.Name, r.Details)
		} else {
			fmt.Fprintf(w, "  \u2713 %s\n", r.Name)
		}
		return
	case kindWarn:
		fmt.Fprintf(w, "  \u26a0 %s\n", r.Name)
	case kindFail:
		fmt.Fprintf(w, "  \u2717 %s\n", r.Name)
	}

	if r.Details != "" {
		fmt.Fprintf(w, "      %s\n", r.Details)
	}
	if r.Hint != "" {
		fmt.Fprintf(w, "      Hint: %s\n", r.Hint)
	}
}

// printSummary renders the tallies and returns the failed count so the caller
// derives the exit code from the same numbers the user just read.
func printSummary(w io.Writer, results []CheckResult) (failed int) {
	fmt.Fprintln(w)

	var passed, warned, skipped int
	passed, failed, warned, skipped = CountResults(results)

	if failed == 0 {
		if warned > 0 {
			fmt.Fprintf(w, "All checks passed, %d warning(s).\n", warned)
		} else {
			fmt.Fprintln(w, "All checks passed.")
		}
		return
	}

	fmt.Fprintf(w, "%d check(s) failed, %d passed", failed, passed)
	if warned > 0 {
		fmt.Fprintf(w, ", %d warning(s)", warned)
	}
	if skipped > 0 {
		fmt.Fprintf(w, ", %d skipped", skipped)
	}
	fmt.Fprintln(w, ".")
	return
}

// buildSSHArgs builds SSH args with timeout options prepended.
func buildSSHArgs(paths *config.Paths, user, ip string, command ...string) []string {
	// Copy sshTimeoutOpts to avoid modifying the package-level slice
	args := make([]string, len(sshTimeoutOpts), len(sshTimeoutOpts)+10)
	copy(args, sshTimeoutOpts)
	return append(args, sshutil.BuildSSHArgs(paths, user, ip, command...)...)
}

// runSSHCommand runs a command on the VM via SSH and returns whether it succeeded.
func runSSHCommand(paths *config.Paths, user, ip string, command ...string) bool {
	return exec.Command("ssh", buildSSHArgs(paths, user, ip, command...)...).Run() == nil
}

// runSSHCommandOutput runs a command on the VM via SSH and returns the output.
func runSSHCommandOutput(paths *config.Paths, user, ip string, command ...string) ([]byte, error) {
	return exec.Command("ssh", buildSSHArgs(paths, user, ip, command...)...).Output()
}

func testSSH(paths *config.Paths, user, ip string) bool {
	return runSSHCommand(paths, user, ip, "true")
}

func testGatewayPing(paths *config.Paths, user, ip, gateway string) bool {
	return runSSHCommand(paths, user, ip, "ping", "-c", "1", "-W", "2", gateway)
}

// testTCPConnect tests raw TCP connectivity from the guest to host:port with
// bash's /dev/tcp (see sshutil.TCPProbeCommand for why not nc). This helps
// distinguish network-level issues (can't TCP connect) from application-level
// issues (TCP works but service not responding correctly).
func testTCPConnect(paths *config.Paths, user, ip, host string, port int) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return runSSHCommand(paths, user, ip, sshutil.TCPProbeCommand(addr, uint16(port)))
}

// testDNSResolution resolves the healthcheck domain inside the guest through its
// configured resolver, which abox points at the gateway (port 53, redirected to
// dnsfilter by iptables PREROUTING); checkDNSConfig verifies that pointing
// separately. getent (glibc) is on every guest image, unlike dig, which the
// Debian and AlmaLinux cloud images do not ship. The timeout bounds a resolver
// that never answers.
func testDNSResolution(paths *config.Paths, user, ip string) bool {
	domain := strings.TrimSuffix(dnsfilter.HealthcheckDomain, ".")
	output, err := runSSHCommandOutput(paths, user, ip, "timeout 5 getent ahosts "+domain)
	if err != nil {
		return false
	}
	return healthcheckResolved(string(output))
}

// healthcheckResolved reports whether `getent ahosts` output contains the
// loopback answer dnsfilter returns for the healthcheck domain. Each line is
// "<address> <socktype> [<name>]".
func healthcheckResolved(output string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == loopbackIP {
			return true
		}
	}
	return false
}

func testHTTPProxy(paths *config.Paths, user, ip, gateway string, httpPort int) bool {
	proxyURL := "http://" + net.JoinHostPort(gateway, strconv.Itoa(httpPort))
	targetURL := fmt.Sprintf("http://%s/", httpfilter.HealthcheckDomain)
	output, err := runSSHCommandOutput(paths, user, ip,
		"curl", "--proxy", proxyURL, targetURL, "--max-time", "5", "-s")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(output)) == "abox healthcheck OK"
}

// checkHostDiskSpace checks if there's enough disk space in the abox data directory.
func checkHostDiskSpace(paths *config.Paths) CheckResult {
	result := CheckResult{Name: CheckNameHostDisk}

	// Check the instances directory which is under ~/.local/share/abox/
	dataDir := paths.Instances
	availableBytes, err := sysutil.DiskFreeBytes(dataDir)
	if err != nil {
		// Degrade gracefully: on platforms without a disk-free query (or a real
		// statfs failure) skip the check rather than fail the whole doctor run.
		result.Passed = true
		result.Details = fmt.Sprintf("skipped: %v", err)
		return result
	}

	availableMB := availableBytes / (1024 * 1024)

	if availableBytes < minHostDiskSpaceBytes {
		result.Passed = false
		result.Details = fmt.Sprintf("%d MB available in %s", availableMB, dataDir)
		result.Hint = "Free up disk space to prevent VM issues"
		return result
	}

	result.Passed = true
	result.Details = fmt.Sprintf("%d MB available", availableMB)
	return result
}

// checkGuestDiskSpace checks if the guest has sufficient disk space.
func checkGuestDiskSpace(paths *config.Paths, user, ip string) CheckResult {
	result := CheckResult{Name: CheckNameGuestDisk}

	output, err := runSSHCommandOutput(paths, user, ip, "df", "-h", "/")
	if err != nil {
		result.Passed = false
		result.Details = "failed to check disk space"
		return result
	}

	lines := strings.Split(string(output), "\n")
	if len(lines) < 2 {
		result.Passed = false
		result.Details = "unexpected df output"
		return result
	}

	// Parse the df output to get use percentage
	fields := strings.Fields(lines[1])
	if len(fields) < 5 {
		result.Passed = false
		result.Details = "unexpected df output format"
		return result
	}

	usePercent := strings.TrimSuffix(fields[4], "%")
	var pct int
	if _, err := fmt.Sscanf(usePercent, "%d", &pct); err != nil {
		result.Passed = false
		result.Details = "failed to parse usage percentage"
		return result
	}

	if pct >= maxGuestDiskUsagePercent {
		result.Passed = false
		result.Details = fmt.Sprintf("%d%% used", pct)
		result.Hint = "Guest disk is nearly full"
		return result
	}

	result.Passed = true
	result.Details = fmt.Sprintf("%d%% used", pct)
	return result
}

// checkDNSUpstream tests if the upstream DNS server is reachable from the host.
func checkDNSUpstream(inst *config.Instance) CheckResult {
	result := CheckResult{Name: CheckNameDNSUpstream}

	// An empty upstream means "use the host's system resolver"; resolve it the
	// same way the daemon does so the reachability check targets the real server.
	upstream := dnsfilter.ResolveUpstream(inst.DNS.Upstream, "8.8.8.8:53")

	// Prefer dig when present; macOS 12+ ships no dig (BIND tools removed), so
	// fall back to a native Go resolver query aimed at the same upstream rather
	// than reporting a spurious "upstream unreachable".
	if _, err := exec.LookPath("dig"); err != nil {
		return checkDNSUpstreamNative(result, upstream)
	}

	// Use dig to test upstream DNS
	cmd := exec.Command("dig", "@"+strings.Split(upstream, ":")[0], "google.com", "+short", "+time=2", "+tries=1")
	output, err := cmd.Output()
	if err != nil {
		result.Passed = false
		result.Details = "failed to reach " + upstream
		result.Hint = "Check host network connectivity and DNS configuration"
		return result
	}

	if strings.TrimSpace(string(output)) == "" {
		result.Passed = false
		result.Details = "empty response from upstream"
		result.Hint = "Upstream DNS may be blocked or misconfigured"
		return result
	}

	result.Passed = true
	result.Details = upstream
	return result
}

// lookupHostVia resolves host against a specific DNS server (host:port) using a
// Go resolver pinned to it, bounded by a 3s overall / 2s dial timeout. Shared
// by the upstream reachability check and the host-side filter probe.
func lookupHostVia(server, host string) ([]string, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, network, server)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return resolver.LookupHost(ctx, host)
}

// checkDNSUpstreamNative tests upstream DNS reachability without the dig binary,
// using a Go resolver whose dialer is pinned to the given upstream (host:port).
// Used on hosts that do not ship dig (e.g. macOS 12+).
func checkDNSUpstreamNative(result CheckResult, upstream string) CheckResult {
	addrs, err := lookupHostVia(upstream, "google.com")
	if err != nil {
		result.Passed = false
		result.Details = "failed to reach " + upstream
		result.Hint = "Check host network connectivity and DNS configuration"
		return result
	}
	if len(addrs) == 0 {
		result.Passed = false
		result.Details = "empty response from upstream"
		result.Hint = "Upstream DNS may be blocked or misconfigured"
		return result
	}

	result.Passed = true
	result.Details = upstream
	return result
}

// checkHTTPUpstream tests if the host can reach external HTTPS endpoints.
func checkHTTPUpstream() CheckResult {
	result := CheckResult{Name: CheckNameHTTPUpstream}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://www.google.com/robots.txt") //nolint:noctx // diagnostic check with timeout
	if err != nil {
		result.Passed = false
		result.Details = "failed to reach external HTTPS"
		result.Hint = "Check host network connectivity"
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result.Passed = false
		result.Details = fmt.Sprintf("HTTP status %d", resp.StatusCode)
		result.Hint = "Check host network connectivity"
		return result
	}

	result.Passed = true
	return result
}

// checkProxyEnvVars verifies HTTP_PROXY and HTTPS_PROXY are set in the guest.
func checkProxyEnvVars(paths *config.Paths, user, ip, gateway string, httpPort int) CheckResult {
	result := CheckResult{Name: CheckNameProxyEnv}

	expectedProxy := "http://" + net.JoinHostPort(gateway, strconv.Itoa(httpPort))

	// Check each variable separately for better error messages
	httpProxyOut, httpErr := runSSHCommandOutput(paths, user, ip, "bash", "-lc", "'printenv HTTP_PROXY'")
	httpsProxyOut, httpsErr := runSSHCommandOutput(paths, user, ip, "bash", "-lc", "'printenv HTTPS_PROXY'")

	httpProxy := strings.TrimSpace(string(httpProxyOut))
	httpsProxy := strings.TrimSpace(string(httpsProxyOut))

	// Check if variables are set
	if httpErr != nil && httpsErr != nil {
		result.Passed = false
		result.Details = "proxy variables not set"
		result.Hint = hintCheckCloudInit
		return result
	}

	if httpErr != nil || httpProxy == "" {
		result.Passed = false
		result.Details = "HTTP_PROXY not set"
		result.Hint = hintCheckCloudInit
		return result
	}

	if httpsErr != nil || httpsProxy == "" {
		result.Passed = false
		result.Details = "HTTPS_PROXY not set"
		result.Hint = hintCheckCloudInit
		return result
	}

	// Check if they match expected
	if httpProxy != expectedProxy || httpsProxy != expectedProxy {
		result.Passed = false
		result.Details = fmt.Sprintf("HTTP_PROXY=%s, HTTPS_PROXY=%s", httpProxy, httpsProxy)
		result.Hint = "Expected " + expectedProxy
		return result
	}

	result.Passed = true
	result.Details = expectedProxy
	return result
}

// checkDNSConfig verifies DNS is configured correctly in the guest.
// Supports systemd-resolved (Debian/Ubuntu), NetworkManager (RHEL/AlmaLinux),
// and direct resolv.conf configuration.
func checkDNSConfig(paths *config.Paths, user, ip, gateway string) CheckResult {
	result := CheckResult{Name: CheckNameDNSConfig}

	// Try systemd-resolved config (Debian/Ubuntu)
	output, err := runSSHCommandOutput(paths, user, ip, "cat", "/etc/systemd/resolved.conf.d/00-abox.conf")
	if err == nil {
		if strings.Contains(string(output), gateway) {
			result.Passed = true
			result.Details = "DNS=" + gateway + " (systemd-resolved)"
			return result
		}
		result.Passed = false
		result.Details = "systemd-resolved config doesn't point to gateway"
		result.Hint = "systemd-resolved may not use the abox DNS filter"
		return result
	}

	// Try NetworkManager config (RHEL/AlmaLinux/Rocky)
	output, err = runSSHCommandOutput(paths, user, ip, "cat", "/etc/NetworkManager/conf.d/99-abox-dns.conf")
	if err == nil && strings.Contains(string(output), "dns=none") {
		// NetworkManager DNS is disabled; check resolv.conf directly
		output, err = runSSHCommandOutput(paths, user, ip, "cat", "/etc/resolv.conf")
		if err == nil && strings.Contains(string(output), gateway) {
			result.Passed = true
			result.Details = "DNS=" + gateway + " (NetworkManager/resolv.conf)"
			return result
		}
	}

	// Fallback: check resolv.conf directly
	output, err = runSSHCommandOutput(paths, user, ip, "cat", "/etc/resolv.conf")
	if err == nil && strings.Contains(string(output), gateway) {
		result.Passed = true
		result.Details = "DNS=" + gateway + " (resolv.conf)"
		return result
	}

	result.Passed = false
	result.Details = "abox DNS config not found"
	result.Hint = hintCheckCloudInit
	return result
}
