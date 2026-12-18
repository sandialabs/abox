//go:build unix

package doctor

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// livePIDFile writes this test process's PID. The real filterPIDAlive accepts
// it as a live abox daemon: daemon.IsAboxProcess compares the PID's executable
// with os.Executable, and both are the test binary.
func livePIDFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "filter.pid")
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCheckFilterConsistency_LiveDaemon covers the states the socket check
// alone cannot see, with a genuinely live PID: a hung daemon (process alive,
// RPC dead) and port drift (daemon listening somewhere other than the
// configured port, so guest redirects miss it).
func TestCheckFilterConsistency_LiveDaemon(t *testing.T) {
	pidFile := livePIDFile(t)
	if alive, _ := filterPIDAlive("dnsfilter", pidFile); !alive {
		t.Fatal("precondition: the test process must register as a live daemon")
	}
	rpcOK, rpcDead := CheckResult{Passed: true}, CheckResult{}

	cases := []struct {
		name                 string
		rpc                  CheckResult
		livePort, configPort int
		want                 resultKind
	}{
		{"healthy", rpcOK, 5353, 5353, kindPass},
		{"hung daemon", rpcDead, 0, 5353, kindFail},
		{"port drift", rpcOK, 5354, 5353, kindFail},
		{"live port unknown", rpcOK, 0, 5353, kindPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checkFilterConsistency(CheckNameDNSConsistency, "dnsfilter", "dev", pidFile, "svc.log", tc.rpc, tc.livePort, tc.configPort)
			if kind(r) != tc.want {
				t.Fatalf("kind = %v, want %v (%+v)", kind(r), tc.want, r)
			}
		})
	}
}

// TestCheckFilterConsistency_StalePID covers a daemon that answers RPC while
// its PID file references no live process: traffic still flows, so it warns.
func TestCheckFilterConsistency_StalePID(t *testing.T) {
	stalePID := filepath.Join(t.TempDir(), "dns.pid")
	r := checkFilterConsistency(CheckNameDNSConsistency, "dnsfilter", "dev", stalePID, "svc.log", CheckResult{Passed: true}, 0, 0)
	if kind(r) != kindWarn {
		t.Fatalf("kind = %v, want warn (%+v)", kind(r), r)
	}
}
