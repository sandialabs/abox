// Package httpfilter provides HTTP/HTTPS proxy filtering with domain allowlisting.
package httpfilter

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/http/httpproxy"

	"github.com/sandialabs/abox/internal/allowlist"
	"github.com/sandialabs/abox/internal/cert"
	"github.com/sandialabs/abox/internal/filterbase"
	"github.com/sandialabs/abox/internal/logging"
)

// Stats holds HTTP filter statistics.
type Stats struct {
	TotalRequests   uint64
	AllowedRequests uint64
	BlockedRequests uint64
	StartTime       time.Time
}

// HealthcheckDomain is a sentinel domain that always responds regardless of mode or allowlist.
// This enables reliable troubleshooting and connectivity checks.
const HealthcheckDomain = "healthcheck.abox.local"

// Server handles HTTP proxy requests with filtering.
type Server struct {
	allowlist.ModeController      // embedded mode controller
	filterbase.TrafficLoggerMixin // embedded traffic logger
	filter                        *allowlist.Filter
	// targetChecker is the SSRF policy: it blocks connections to dangerous
	// destination IPs (loopback/private/link-local/metadata) unless the operator
	// permitted the range via allow_private_targets. Set once before Start; read
	// on the request path and (authoritatively) in the dial Control callback. The
	// nil/zero value denies all dangerous ranges, so the filter is fail-closed
	// even if a setter is never called.
	targetChecker *filterbase.TargetChecker
	// mitmExceptions holds domains carried as a transparent tunnel even when MITM is
	// enabled (cert-pinned apps). It is consulted in decideConnect only after the
	// allowlist + SSRF checks pass, so it never grants access — it only downgrades an
	// already-allowed host from interception to a tunnel. Never nil (see NewServer);
	// an empty matcher makes the feature an inert no-op. Set once before Start.
	mitmExceptions *allowlist.Filter
	stats          Stats

	// HTTP server + proxy plumbing
	server       *http.Server
	listener     net.Listener
	proxyHandler http.Handler
	transport    *http.Transport
	// proxyForURL resolves the upstream proxy for a target URL, captured once
	// in NewServer from http_proxy/https_proxy/no_proxy. Both the transport
	// path and the non-MITM tunnel path consult it; nil result = dial direct.
	// Tests inject a fake before Start (httpproxy never proxies loopback, so
	// env vars can't drive the proxied path against 127.0.0.1 origins).
	proxyForURL  func(*url.URL) (*url.URL, error)
	reverseProxy *httputil.ReverseProxy

	// secretInjections holds the active secret-injection rules grouped by canonical
	// host. Published as an immutable map via an atomic pointer so the Rewrite hot
	// path reads without locking; nil until SetSecretInjections is called.
	secretInjections atomic.Pointer[map[string][]SecretRule]

	// http1Server is the timeout template for the per-connection http.Server
	// that serves an intercepted MITM connection — h1 and h2 alike, since
	// net/http derives its HTTP/2 config from these same fields.
	http1Server *http.Server

	// hijack lifecycle: outer http.Server.Shutdown does not track hijacked
	// connections, so we manage MITM/tunnel session teardown ourselves.
	// activeConns counts each trackedConn-wrapped session and decrements when
	// the wrapper's Close fires (which happens whether the inner server, a
	// ReverseProxy hijack handoff, or the watcher closes it).
	activeConns  sync.WaitGroup
	hijackCtx    context.Context
	hijackCancel context.CancelFunc

	// TLS MITM fields.
	//
	// mitmReady is the publish flag: it is Stored true (last) by LoadCA after
	// caCert/caKey are written, so any goroutine that observes mitmReady==true is
	// guaranteed to see those writes. Invariant: caCert/caKey must only be read on
	// a path already gated by mitmReady.Load()==true (generateCertForHost is
	// reached only via intercept→actionIntercept, which decideConnect returns only
	// after mitmReady is true).
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	certCache     sync.Map      // map[string]*certCacheEntry - cached host certificates
	mitmReady     atomic.Bool   // true once MITM CA is configured
	loadOnce      sync.Once     // guards CA publish + cleanup-routine spawn against double LoadCA
	cleanupDone   chan struct{} // closed when background cleanup routine exits
	cleanupCancel func()        // cancels background cleanup
	startErr      chan error    // receives non-fatal startup errors

	// handshakeTimeout bounds the inner TLS handshake on an intercepted MITM
	// connection. A client that completes CONNECT but stalls the ClientHello
	// would otherwise pin a goroutine + conn for the server's lifetime.
	handshakeTimeout time.Duration

	// maxConns caps concurrent client connections (0 = unlimited). Bounds host
	// fd/goroutine use against a hostile VM. Read once in Start.
	maxConns int

	// allowedPorts is the set of destination ports the proxy may reach (config:
	// http.allowed_ports). nil means "use the built-in defaults" (443 for
	// CONNECT/tunnel, 80+443 for absolute-URI forward requests). When non-nil it
	// replaces the default for both paths. Set once before Start; read on the
	// request path. Restricting the port prevents an allowlisted host from being
	// reached on an arbitrary port (e.g. raw-TCP smuggling through a CONNECT
	// tunnel). Guest-supplied, so widening it beyond the default is surfaced by
	// the abox.yaml trust prompt (boxfile.SecuritySummary).
	allowedPorts map[int]bool

	// TLS key logging for packet capture (abox tap)
	keyLog     *keyLogWriter // shared writer set on all MITM TLS configs
	keyLogFile *os.File      // backing file, nil when not logging
}

// certCacheEntry wraps a certificate with metadata for cache management.
type certCacheEntry struct {
	cert       *tls.Certificate
	lastAccess atomic.Int64 // Unix nano timestamp for thread-safe access tracking
}

// maxCertCacheSize limits the certificate cache to prevent unbounded memory growth.
const maxCertCacheSize = 1000

// certCleanupInterval is how often the background routine cleans expired certificates.
const certCleanupInterval = 5 * time.Minute

// keyLogWriter is a thread-safe writer for TLS session keys in NSS Key Log format.
// It is set once on TLS configs and the underlying destination is swapped at runtime
// via StartKeyLog/StopKeyLog. When disabled (w == nil), writes are silently discarded.
type keyLogWriter struct {
	mu sync.Mutex
	w  io.Writer // nil = disabled
}

func (k *keyLogWriter) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.w == nil {
		return len(p), nil // discard when disabled
	}
	return k.w.Write(p)
}

// NewServer creates a new HTTP proxy server.
func NewServer(filter *allowlist.Filter, passive bool) *Server {
	s := &Server{
		filter:         filter,
		targetChecker:  &filterbase.TargetChecker{}, // deny all dangerous ranges until configured
		mitmExceptions: allowlist.NewFilter(),       // empty = no exceptions until SetMITMExceptions
		stats: Stats{
			StartTime: time.Now(),
		},
		keyLog: &keyLogWriter{},
	}
	s.SetActive(!passive)

	// httpproxy.FromEnvironment (not http.ProxyFromEnvironment) because the
	// stdlib func caches the environment in a package-level sync.Once.
	s.proxyForURL = httpproxy.FromEnvironment().ProxyFunc()
	// Protocols enables the h2 round-tripper so upstream h2 responses
	// (including trailers) are forwarded by ReverseProxy. Setting it
	// supersedes ForceAttemptHTTP2.
	transportProtocols := new(http.Protocols)
	transportProtocols.SetHTTP1(true)
	transportProtocols.SetHTTP2(true)
	s.transport = &http.Transport{
		Proxy:                 func(r *http.Request) (*url.URL, error) { return s.proxyForURL(r.URL) },
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, Control: s.dialControl}).DialContext,
		Protocols:             transportProtocols,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", protoHTTP11},
		},
	}
	s.reverseProxy = newReverseProxy(s)
	// http1Server is the config template for intercepted MITM connections
	// (proxy.go intercept clones the relevant fields per-call). ReadHeaderTimeout
	// bounds slow-headers attacks; IdleTimeout bounds keepalive lingering. We
	// deliberately omit WriteTimeout here — it would kill long-lived MITM
	// flows (WebSockets, SSE, large downloads).
	s.http1Server = &http.Server{
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s.hijackCtx, s.hijackCancel = context.WithCancel(context.Background())
	// Matches the upstream transport's TLSHandshakeTimeout above.
	s.handshakeTimeout = 10 * time.Second
	// Default connection cap; serve.go overrides from instance config. A
	// concrete default here keeps the cap on even for legacy configs.
	s.maxConns = 512
	s.proxyHandler = newProxyHandler(s)
	return s
}

// extractHost extracts the hostname from a host:port string.
//
// Handles three input shapes:
//   - "example.com:443" or "1.2.3.4:443" — SplitHostPort returns the host.
//   - "[::1]:443" — SplitHostPort returns "::1" without brackets.
//   - "[::1]" or "example.com" or "1.2.3.4" — no port: bracket-strip IPv6
//     literals, return the rest as-is. Without bracket stripping, a bare
//     "[::1]" Host header would pass through to SSRF and allowlist checks
//     with brackets included, silently bypassing both.
func extractHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// trackConn wraps conn so its eventual Close decrements activeConns. Caller
// uses the returned trackedConn (its embedded net.Conn is the original) for
// everything downstream — tls.Server, io.Copy, etc. — so any Close that flows
// through the wrapper deregisters from Shutdown's drain.
func (s *Server) trackConn(conn net.Conn) *trackedConn {
	s.activeConns.Add(1)
	return &trackedConn{
		Conn:    conn,
		onClose: s.activeConns.Done,
		closed:  make(chan struct{}),
	}
}

// urlString returns r.URL.String(), or "" if r or r.URL is nil.
// Defensive even though stdlib h1/h2 servers guarantee non-nil URLs.
func urlString(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return r.URL.String()
}

// checkHost performs common request checking logic.
// Returns (allowed bool, blockedBySSRF bool).
func (s *Server) checkHost(host string) (allowed, blockedBySSRF bool) {
	explicitlyAllowed := s.filter.IsAllowed(host)

	// SSRF protection: block requests to dangerous target IPs
	// (loopback/private/link-local/metadata) unless the operator permitted the
	// range via allow_private_targets. This runs even for allowlisted hosts: the
	// proxy dials from the HOST, so an allowlisted domain rebound/poisoned to a
	// private or metadata IP would otherwise be an SSRF vector. When host is a
	// hostname (not an IP literal) this is a no-op — the authoritative check runs
	// post-resolution in dialControl.
	if s.targetChecker.IsBlocked(host) {
		return false, true
	}

	// Log domain if in passive mode (captures to profile)
	if !s.IsActive() {
		s.LogDomain("HTTP", host)
		logging.Debug("http request forwarded (passive mode)",
			"host", host,
		)
	}

	allowed = explicitlyAllowed || !s.IsActive()
	return allowed, false
}

// auditPortBlocked records a request rejected because its destination port is
// not in the allowed set. host is the bare hostname, hostPort the full target,
// urlStr the request URL for forward requests ("" for CONNECT).
func (s *Server) auditPortBlocked(host, hostPort, urlStr string) {
	atomic.AddUint64(&s.stats.TotalRequests, 1)
	atomic.AddUint64(&s.stats.BlockedRequests, 1)
	logging.Audit("http blocked disallowed port",
		"action", logging.ActionHTTPBlockPort,
		"host", host,
		"target", hostPort,
	)
	if logger := s.TrafficLogger(); logger != nil {
		opts := []logging.EventOption{}
		if urlStr != "" {
			opts = append(opts, logging.WithURL(urlStr))
		}
		logger.LogBlock(host, "port_not_allowed", "", opts...)
	}
}

// decideConnect is the policy callback invoked from proxy.go for every CONNECT
// request. It runs the allowlist + SSRF check on the CONNECT target and
// returns the proxy action.
//
// Stats: blocked-at-CONNECT increments TotalRequests + BlockedRequests here.
// Allowed-with-intercept defers per-request counting to decideRequest.
// Allowed-without-MITM (tunnel) counts as one allow here.
func (s *Server) decideConnect(host string) connectAction {
	allowed, blockedBySSRF := s.checkHost(host)

	if blockedBySSRF {
		atomic.AddUint64(&s.stats.TotalRequests, 1)
		atomic.AddUint64(&s.stats.BlockedRequests, 1)
		logging.Audit("https blocked private IP",
			"action", logging.ActionHTTPBlockSSRF,
			"host", host,
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogBlock(host, "ssrf_private_ip", "")
		}
		return actionReject
	}

	if !allowed {
		atomic.AddUint64(&s.stats.TotalRequests, 1)
		atomic.AddUint64(&s.stats.BlockedRequests, 1)
		logging.Audit("https blocked",
			"action", logging.ActionHTTPBlock,
			"host", host,
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogBlock(host, "not_in_allowlist", "")
		}
		return actionReject
	}

	if !s.mitmReady.Load() {
		// No MITM CA loaded: allow the already-checked CONNECT target through
		// as a transparent tunnel. We cannot inspect inner traffic in this
		// mode, so domain fronting cannot be detected. Enable MITM (LoadCA)
		// for full protection.
		atomic.AddUint64(&s.stats.TotalRequests, 1)
		atomic.AddUint64(&s.stats.AllowedRequests, 1)
		logging.Debug("https allowed without MITM inspection",
			"host", host,
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogAllow(host, "")
		}
		return actionTunnel
	}

	// MITM exception: the host is allowlisted and passed SSRF, but is configured to
	// bypass interception (e.g. a TLS-pinned app the proxy cannot MITM). Downgrade to
	// a transparent tunnel. This never grants access — access was decided above. We
	// forfeit inner-Host/domain-fronting inspection for this host, identical to global
	// mitm:false but scoped to one domain, so audit it distinctly. The mitmReady guard
	// above means this branch is reached only when MITM is on, so it cannot double-count
	// with the no-CA tunnel branch.
	if s.mitmExceptions.IsAllowed(host) {
		atomic.AddUint64(&s.stats.TotalRequests, 1)
		atomic.AddUint64(&s.stats.AllowedRequests, 1)
		logging.Audit("https tunneled without MITM inspection (mitm_exception)",
			"action", logging.ActionHTTPTunnelException,
			"host", host,
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogAllow(host, "", logging.WithReason("mitm_exception"))
		}
		return actionTunnel
	}

	return actionIntercept
}

// decideRequest is the policy callback invoked from proxy.go for every
// fully-parsed inbound request (forward proxy and post-MITM, h1 and h2 alike).
// connectTarget is "" for forward-proxy requests and the CONNECT host for
// post-MITM requests.
func (s *Server) decideRequest(r *http.Request, connectTarget string) requestDecision {
	if r == nil {
		return requestDecision{forward: false, status: http.StatusBadRequest, body: "bad request\n"}
	}

	atomic.AddUint64(&s.stats.TotalRequests, 1)

	host := extractHost(r.Host)

	// Healthcheck shortcut: always allow, regardless of mode or allowlist.
	// Skip it for MITM'd requests whose inner Host differs from the CONNECT
	// target, so a spoofed inner Host can't claim healthcheck status (and
	// dodge the cross-origin audit) while tunneled to a different target.
	if strings.EqualFold(host, HealthcheckDomain) &&
		(connectTarget == "" || strings.EqualFold(extractHost(connectTarget), host)) {
		atomic.AddUint64(&s.stats.AllowedRequests, 1)
		return requestDecision{
			forward: false,
			status:  http.StatusOK,
			body:    "abox healthcheck OK\n",
		}
	}

	allowed, blockedBySSRF := s.checkHost(host)

	if blockedBySSRF {
		atomic.AddUint64(&s.stats.BlockedRequests, 1)
		logging.Audit("http blocked private IP",
			"action", logging.ActionHTTPBlockSSRF,
			"host", host,
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogBlock(host, "ssrf_private_ip", "",
				logging.WithMethod(r.Method), logging.WithURL(urlString(r)))
		}
		return requestDecision{forward: false, status: http.StatusForbidden, body: "Access denied\n"}
	}

	if !allowed {
		atomic.AddUint64(&s.stats.BlockedRequests, 1)
		s.logNotAllowed(r, host, connectTarget)
		return requestDecision{forward: false, status: http.StatusForbidden, body: "Access denied\n"}
	}

	atomic.AddUint64(&s.stats.AllowedRequests, 1)

	// Cross-origin allow: MITM'd request whose inner Host differs from the
	// CONNECT target, but both are allowlisted. Not a block (no unallowed
	// traffic), yet the request is delivered to the pinned CONNECT target while
	// claiming a different Host — audit it so the mismatch is visible.
	allowOpts := []logging.EventOption{logging.WithMethod(r.Method), logging.WithURL(urlString(r))}
	if connectTarget != "" && !strings.EqualFold(extractHost(connectTarget), host) {
		logging.Audit("https allowed cross-origin host",
			"action", logging.ActionHTTPAllowFronting,
			"connect_host", connectTarget,
			"host_header", host,
			"url", urlString(r),
		)
		allowOpts = append(allowOpts, logging.WithReason("cross_origin_allowed"))
	}

	if logger := s.TrafficLogger(); logger != nil {
		logger.LogAllow(host, "", allowOpts...)
	}
	return requestDecision{forward: true}
}

// logNotAllowed records a request blocked because its host is not allowlisted,
// distinguishing domain fronting (MITM'd inner Host differs from the CONNECT
// target) from a plain allowlist miss.
func (s *Server) logNotAllowed(r *http.Request, host, connectTarget string) {
	// Domain fronting: HTTPS inner Host differs from CONNECT target.
	// Only meaningful for MITM'd requests (connectTarget != "").
	// connectTarget is "host:port"; compare bare hosts.
	if connectTarget != "" && !strings.EqualFold(extractHost(connectTarget), host) {
		logging.Audit("https blocked domain fronting",
			"action", logging.ActionHTTPBlockFronting,
			"connect_host", connectTarget,
			"host_header", host,
			"url", urlString(r),
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogBlock(host, "domain_fronting", "",
				logging.WithMethod(r.Method), logging.WithURL(urlString(r)))
		}
	} else {
		logging.Audit("http blocked",
			"action", logging.ActionHTTPBlock,
			"host", host,
		)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogBlock(host, "not_in_allowlist", "",
				logging.WithMethod(r.Method), logging.WithURL(urlString(r)))
		}
	}
}

// SetMaxConns sets the concurrent client-connection cap. n <= 0 means
// unlimited. Must be called before Start (read once there).
func (s *Server) SetMaxConns(n int) {
	if n < 0 {
		n = 0
	}
	s.maxConns = n
}

// defaultConnectPorts / defaultForwardPorts are the built-in destination-port
// allowlists used when http.allowed_ports is unset. CONNECT (and its tunnel)
// defaults to HTTPS only; absolute-URI forward requests also allow plain HTTP.
var (
	defaultConnectPorts = map[int]bool{443: true}
	defaultForwardPorts = map[int]bool{80: true, 443: true}
)

// SetAllowedPorts overrides the destination-port allowlist for both the CONNECT
// and forward paths (config: http.allowed_ports). An empty/nil slice restores
// the built-in defaults. Must be called before Start. Invalid entries (outside
// 1-65535) are ignored; duplicates are de-duplicated.
func (s *Server) SetAllowedPorts(ports []int) {
	if len(ports) == 0 {
		s.allowedPorts = nil
		return
	}
	set := make(map[int]bool, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			set[p] = true
		}
	}
	if len(set) == 0 {
		s.allowedPorts = nil
		return
	}
	s.allowedPorts = set
}

// portAllowed reports whether the destination port in hostPort is permitted.
// isConnect selects the CONNECT/tunnel default set (443) vs the forward default
// set (80+443); a configured allowedPorts overrides both. scheme supplies the
// default port when hostPort carries none (forward requests often omit it).
//
// It fails CLOSED: any parse error other than a genuinely missing port (which
// falls back to the scheme default) is treated as not-allowed. This prevents a
// malformed Host from silently bypassing the port restriction.
func (s *Server) portAllowed(hostPort, scheme string, isConnect bool) bool {
	allowed := s.allowedPorts
	if allowed == nil {
		if isConnect {
			allowed = defaultConnectPorts
		} else {
			allowed = defaultForwardPorts
		}
	}

	_, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		// Missing port: use the scheme default (http=80, https=443). Any other
		// parse error is treated as unparseable → fail closed.
		if !strings.Contains(err.Error(), "missing port") {
			return false
		}
		switch scheme {
		case schemeHTTP:
			portStr = "80"
		default:
			portStr = "443"
		}
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return allowed[port]
}

// SetAllowPrivateTargets configures the opt-in list of otherwise-blocked
// destination CIDRs the proxy may connect to (config: http.allow_private_targets).
// An empty list keeps the default deny-all-dangerous posture. Must be called
// before Start. On an invalid CIDR it returns the error and leaves the previous
// (fail-closed) checker in place.
//
// Note: when an upstream proxy (https_proxy) is configured, the target is
// resolved by that proxy, not locally, so the resolved-IP gate cannot see it; a
// private-IP upstream proxy itself must be listed here to be dialable.
func (s *Server) SetAllowPrivateTargets(cidrs []string) error {
	tc, err := filterbase.NewTargetChecker(cidrs)
	if err != nil {
		return err
	}
	s.targetChecker = tc
	return nil
}

// SetMITMExceptions configures the domains carried as a transparent tunnel even
// when MITM is enabled (config: http.mitm_exceptions), for apps that pin
// certificates and break under interception. Matching is suffix-based (a host
// covers its subdomains), mirroring the allowlist. An empty list disables the
// feature. Must be called before Start. Exceptions never grant access — the
// allowlist + SSRF checks in decideConnect run first and still apply.
//
// A leading "*." is stripped so "*.example.com" behaves like "example.com" (the
// suffix matcher already covers subdomains). This mirrors the allowlist loader and
// config.ValidateMITMExceptions, so runtime matching honors exactly what config
// validation accepts — otherwise a "*."-prefixed entry would be stored with the
// literal "*" label and silently match nothing.
func (s *Server) SetMITMExceptions(domains []string) {
	normalized := make([]string, len(domains))
	for i, d := range domains {
		normalized[i] = strings.TrimPrefix(strings.TrimSpace(d), "*.")
	}
	s.mitmExceptions.Replace(normalized)
}

// dialControl is the net.Dialer.Control callback installed on every direct dial
// (the transport path and the non-MITM tunnel path). It runs after DNS
// resolution with address as the concrete "ip:port" the kernel is about to
// connect to, so it is the authoritative SSRF gate: it defeats DNS rebinding
// (the resolved IP is checked, not the requested hostname) for allowlisted and
// non-allowlisted hosts alike. Returning an error aborts the connection.
func (s *Server) dialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if s.targetChecker.IsBlocked(host) {
		// Account and log the block so a dial-time SSRF/rebinding block shows up in
		// `abox http status` and the traffic log, not just the audit sink — mirroring
		// the DNS rebinding path. We do NOT decrement the earlier AllowedRequests
		// increment: it is per-request while this callback fires per-dial (connection
		// reuse and the upstream-proxy dialers break any 1:1 pairing), so a decrement
		// could underflow the counter. The rare over-count of Allowed on a rebind is
		// preferable. Note `host` here is the resolved IP (address is post-resolution
		// ip:port), so the log records the IP rather than the original hostname.
		atomic.AddUint64(&s.stats.BlockedRequests, 1)
		if logger := s.TrafficLogger(); logger != nil {
			logger.LogBlock(host, "ssrf_private_ip", "")
		}
		logging.Audit("http blocked private IP (post-resolution)",
			"action", logging.ActionHTTPBlockSSRF,
			"addr", address,
		)
		return fmt.Errorf("connection to %s blocked: private target not permitted", host)
	}
	return nil
}

// Start starts the HTTP proxy server.
func (s *Server) Start(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	s.listener = listener

	// Get actual port if port 0 was specified
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return errors.New("failed to get TCP address")
	}

	s.SetListenPort(tcpAddr.Port)

	// Cap concurrent connections to bound host fd/goroutine use against a
	// hostile VM. LimitListener queues excess Accepts; it covers hijacked
	// MITM/tunnel conns too because the limit-wrapped conn's Close (reached via
	// trackedConn) releases the semaphore. s.listener stays the raw listener so
	// Shutdown/Addr operate on it.
	served := listener
	if s.maxConns > 0 {
		served = newLimitedListener(listener, s.maxConns)
	}

	s.server = &http.Server{
		Handler:      s.proxyHandler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	s.startErr = make(chan error, 1)
	go func() {
		if err := s.server.Serve(served); err != nil && err != http.ErrServerClosed {
			s.startErr <- err
		}
	}()

	return nil
}

// StartErr returns a channel that receives startup errors.
func (s *Server) StartErr() <-chan error {
	return s.startErr
}

// Shutdown gracefully shuts down the server.
//
// Order:
//  1. Start the outer http.Server.Shutdown in a goroutine. It sets the
//     server's shuttingDown flag synchronously, so by the time any subsequent
//     work begins, the listener has stopped accepting new requests — this
//     closes the (otherwise theoretical) window in which a fresh CONNECT
//     would call activeConns.Add(1) concurrent with our Wait.
//  2. Cancel the hijack context: watchers close their tracked conns, which
//     cascades through the inner h2/h1 servers and any ReverseProxy hijack
//     handoff, letting each trackedConn's Done fire.
//  3. Drain the cert cleanup routine and the upstream connection pool.
//  4. Wait for activeConns to drain (bounded by ctx).
//  5. Wait for the outer server.Shutdown goroutine to return (also bounded).
func (s *Server) Shutdown(ctx context.Context) error {
	s.StopKeyLog()

	if ctx == nil {
		ctx = context.Background()
	}

	serverDone := make(chan error, 1)
	go func() {
		if s.server != nil {
			serverDone <- s.server.Shutdown(ctx)
		} else {
			serverDone <- nil
		}
	}()

	if s.hijackCancel != nil {
		s.hijackCancel()
	}

	// Gate on mitmReady so the cleanupCancel/cleanupDone reads carry the same
	// publish guarantee as caCert/caKey: both are written before mitmReady.Store
	// inside loadOnce, so observing mitmReady==true makes them visible without a
	// separate lock. When MITM is disabled the Once never ran and both are nil.
	if s.mitmReady.Load() && s.cleanupCancel != nil {
		s.cleanupCancel()
		select {
		case <-s.cleanupDone:
		case <-ctx.Done():
		}
	}

	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}

	connsDone := make(chan struct{})
	go func() {
		s.activeConns.Wait()
		close(connsDone)
	}()
	select {
	case <-connsDone:
	case <-ctx.Done():
	}

	select {
	case err := <-serverDone:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StartKeyLog begins writing TLS session keys to the given file path.
// Keys are written in NSS Key Log format for use with Wireshark/Suricata.
func (s *Server) StartKeyLog(path string) error {
	s.stopKeyLogLocked() // close any existing keylog

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("failed to open keylog file: %w", err)
	}

	s.keyLog.mu.Lock()
	s.keyLogFile = f
	s.keyLog.w = f
	s.keyLog.mu.Unlock()

	logging.Debug("TLS key logging started", "path", path)
	return nil
}

// StopKeyLog stops writing TLS session keys and closes the backing file.
func (s *Server) StopKeyLog() {
	s.stopKeyLogLocked()
}

func (s *Server) stopKeyLogLocked() {
	s.keyLog.mu.Lock()
	s.keyLog.w = nil
	f := s.keyLogFile
	s.keyLogFile = nil
	s.keyLog.mu.Unlock()

	if f != nil {
		f.Close()
		logging.Debug("TLS key logging stopped")
	}
}

// GetStats returns current statistics.
func (s *Server) GetStats() Stats {
	return Stats{
		TotalRequests:   atomic.LoadUint64(&s.stats.TotalRequests),
		AllowedRequests: atomic.LoadUint64(&s.stats.AllowedRequests),
		BlockedRequests: atomic.LoadUint64(&s.stats.BlockedRequests),
		StartTime:       s.stats.StartTime,
	}
}

// InitTrafficLogger initializes the traffic logger for this server.
func (s *Server) InitTrafficLogger(logPath string) error {
	return s.TrafficLoggerMixin.InitTrafficLogger(logPath, schemeHTTP)
}

// LoadCA loads a CA certificate and key for TLS MITM.
// Once loaded, HTTPS connections will be intercepted and decrypted.
// This also starts a background routine to clean expired certificates.
//
// A failed load (bad/missing files) returns an error and may be retried. The
// first successful load is the one that takes effect: a later successful LoadCA
// is a no-op for the active CA (the cleanup routine is spawned only once).
func (s *Server) LoadCA(certPath, keyPath string) error {
	caCert, caKey, err := cert.LoadCA(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("failed to load CA: %w", err)
	}

	// cert.LoadCA stays outside loadOnce so the call remains retryable and its
	// error is returned normally. loadOnce guards only the publish + cleanup-
	// routine spawn, so a second LoadCA cannot orphan the first certCleanupRoutine.
	// A second successful LoadCA is therefore a no-op for the active CA.
	s.loadOnce.Do(func() {
		s.caCert = caCert
		s.caKey = caKey

		// Start background certificate cleanup routine
		ctx, cancel := context.WithCancel(context.Background())
		s.cleanupCancel = cancel
		s.cleanupDone = make(chan struct{})
		go s.certCleanupRoutine(ctx)

		s.mitmReady.Store(true) // publish LAST: see the mitmReady invariant above
	})

	logging.Debug("MITM CA loaded", "cert", certPath)
	return nil
}

// IsMITMEnabled returns true if TLS MITM is configured.
func (s *Server) IsMITMEnabled() bool {
	return s.mitmReady.Load()
}

// generateCertForHost returns a TLS config with a certificate for the given host.
// Certificates are cached to avoid regenerating for each request. The proxy
// intercept path clones the returned config before mutating NextProtos.
func (s *Server) generateCertForHost(host string) (*tls.Config, error) {
	now := time.Now()
	nowNano := now.UnixNano()

	// Check cache first
	if cached, ok := s.certCache.Load(host); ok {
		entry, ok := cached.(*certCacheEntry)
		switch {
		case !ok:
			s.certCache.Delete(host)
		case entry.cert.Leaf != nil && entry.cert.Leaf.NotAfter.After(now):
			// Update last access time atomically for LRU tracking
			entry.lastAccess.Store(nowNano)
			return &tls.Config{
				Certificates: []tls.Certificate{*entry.cert},
				MinVersion:   tls.VersionTLS12,      // Enforce TLS 1.2+ to prevent downgrade attacks
				NextProtos:   []string{protoHTTP11}, // Overridden to ["h2", "http/1.1"] by the proxy intercept path
				KeyLogWriter: s.keyLog,              // TLS session key export for abox tap
			}, nil
		default:
			// Certificate expired, remove from cache
			s.certCache.Delete(host)
		}
	}

	// Generate new certificate signed by our CA
	hostCert, err := cert.SignHostCert(host, s.caCert, s.caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign certificate for %s: %w", host, err)
	}

	// Enforce cache size limit before adding new entry
	s.evictOldestIfNeeded()

	// Cache and return
	entry := &certCacheEntry{
		cert: hostCert,
	}
	entry.lastAccess.Store(nowNano)
	s.certCache.Store(host, entry)

	return &tls.Config{
		Certificates: []tls.Certificate{*hostCert},
		MinVersion:   tls.VersionTLS12,      // Enforce TLS 1.2+ to prevent downgrade attacks
		NextProtos:   []string{protoHTTP11}, // Overridden to ["h2", "http/1.1"] by the proxy intercept path
		KeyLogWriter: s.keyLog,              // TLS session key export for abox tap
	}, nil
}

// evictOldestIfNeeded removes the oldest 10% of cache entries when the cache exceeds
// maxCertCacheSize. Batch eviction amortizes the O(n) scan cost across multiple entries.
func (s *Server) evictOldestIfNeeded() {
	var (
		count   int
		entries []struct {
			key        any
			accessTime int64
		}
	)

	s.certCache.Range(func(key, value any) bool {
		count++
		entry, ok := value.(*certCacheEntry)
		if !ok {
			s.certCache.Delete(key)
			return true
		}
		entries = append(entries, struct {
			key        any
			accessTime int64
		}{key, entry.lastAccess.Load()})
		return true
	})

	if count < maxCertCacheSize {
		return
	}

	// Evict oldest 10% to amortize the O(n) scan
	evictCount := max(count/10, 1)

	// Sort by access time ascending
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].accessTime < entries[j].accessTime
	})

	for i := 0; i < evictCount && i < len(entries); i++ {
		s.certCache.Delete(entries[i].key)
	}
}

// certCleanupRoutine periodically removes expired certificates from the cache.
func (s *Server) certCleanupRoutine(ctx context.Context) {
	defer close(s.cleanupDone)

	ticker := time.NewTicker(certCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.cleanExpiredCerts()
		}
	}
}

// cleanExpiredCerts removes all expired certificates from the cache.
func (s *Server) cleanExpiredCerts() {
	now := time.Now()
	var expiredKeys []string

	s.certCache.Range(func(key, value any) bool {
		entry, ok := value.(*certCacheEntry)
		if !ok {
			s.certCache.Delete(key)
			return true
		}
		if entry.cert.Leaf != nil && entry.cert.Leaf.NotAfter.Before(now) {
			if k, ok := key.(string); ok {
				expiredKeys = append(expiredKeys, k)
			}
		}
		return true
	})

	for _, key := range expiredKeys {
		s.certCache.Delete(key)
	}

	if len(expiredKeys) > 0 {
		logging.Debug("cleaned expired certificates from cache", "count", len(expiredKeys))
	}
}
