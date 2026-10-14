package doctor

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sandialabs/abox/internal/dnsfilter"
	"github.com/sandialabs/abox/internal/filterbase"
	"github.com/sandialabs/abox/internal/httpfilter"
)

// Host-side filter probes: when SSH into the guest is down, every in-VM check
// skips and the user cannot tell a broken guest from a broken filter. These
// probe the filter daemons from the host directly, at the addresses they
// actually bind (platform-dependent — see internal/filterbase listen_*.go), so
// a failure here means the filter itself is broken and a pass points the
// investigation at the guest or the path to it.

// loopbackIP is both the address a wildcard-bound filter is dialed at and the
// answer the dnsfilter healthcheck domain resolves to.
const loopbackIP = "127.0.0.1"

// hostProbeAddr converts a filter listen address into one the host can dial:
// a wildcard bind is reachable via loopback.
func hostProbeAddr(listenAddr string) string {
	if listenAddr == "0.0.0.0" {
		return loopbackIP
	}
	return listenAddr
}

// checkHostDNSProbe queries the dnsfilter healthcheck domain directly at the
// daemon's listen address.
func checkHostDNSProbe(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameHostDNSProbe}
	// A stopped VM has no guest to disambiguate against; running the probe
	// would pass with "the problem is guest-side", blaming a nonexistent fault.
	if !st.vmRunning {
		result.Skipped = true
		result.Details = detailVMNotRunning
		return result
	}
	if st.sshWorks {
		result.Skipped = true
		result.Details = "covered by in-VM checks"
		return result
	}
	if !st.dnsResult.Passed {
		result.Skipped = true
		result.Details = "DNS filter not running"
		return result
	}

	port := st.inst.DNS.Port
	if st.dnsLivePort != 0 {
		port = st.dnsLivePort
	}
	server := net.JoinHostPort(hostProbeAddr(filterbase.DNSListenAddress(st.inst.Gateway)), strconv.Itoa(port))

	// LookupHost wants no trailing dot on the query name.
	addrs, err := lookupHostVia(server, strings.TrimSuffix(dnsfilter.HealthcheckDomain, "."))
	if err != nil {
		result.Details = fmt.Sprintf("healthcheck query to %s failed: %v", server, err)
		result.Hint = "the DNS filter is not answering; check " + st.paths.DNSServiceLog
		return result
	}
	if slices.Contains(addrs, loopbackIP) {
		result.Passed = true
		result.Details = "filter healthy at " + server + "; the problem is guest-side"
		return result
	}
	result.Details = fmt.Sprintf("unexpected healthcheck answer from %s: %v", server, addrs)
	result.Hint = "check " + st.paths.DNSServiceLog
	return result
}

// checkHostHTTPProbe fetches the httpfilter healthcheck URL through the proxy
// directly at the daemon's listen address.
func checkHostHTTPProbe(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameHostHTTPProbe}
	// See checkHostDNSProbe: no guest, nothing to disambiguate.
	if !st.vmRunning {
		result.Skipped = true
		result.Details = detailVMNotRunning
		return result
	}
	if st.sshWorks {
		result.Skipped = true
		result.Details = "covered by in-VM checks"
		return result
	}
	if !st.httpResult.Passed {
		result.Skipped = true
		result.Details = "HTTP filter not running"
		return result
	}

	port := st.inst.HTTP.Port
	if st.httpLivePort != 0 {
		port = st.httpLivePort
	}
	proxyAddr := net.JoinHostPort(hostProbeAddr(filterbase.HTTPListenAddress(st.inst.Gateway)), strconv.Itoa(port))
	proxyURL := &url.URL{Scheme: "http", Host: proxyAddr}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	resp, err := client.Get("http://" + httpfilter.HealthcheckDomain + "/") //nolint:noctx // diagnostic check with timeout
	if err != nil {
		result.Details = fmt.Sprintf("healthcheck via proxy %s failed: %v", proxyAddr, err)
		result.Hint = "the HTTP filter is not answering; check " + st.paths.HTTPServiceLog
		return result
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if strings.TrimSpace(string(body)) != "abox healthcheck OK" {
		result.Details = fmt.Sprintf("unexpected healthcheck response via %s (status %d)", proxyAddr, resp.StatusCode)
		result.Hint = "check " + st.paths.HTTPServiceLog
		return result
	}

	result.Passed = true
	result.Details = "filter healthy at " + proxyAddr + "; the problem is guest-side"
	return result
}
