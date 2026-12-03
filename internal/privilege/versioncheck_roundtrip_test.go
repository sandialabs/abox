//go:build linux || darwin

package privilege

import "testing"

// TestPingReplyRoundTrip verifies that the reply the helper server actually
// sends (pingReply) passes the client-side check, preventing the reply format
// and the parser from drifting apart. It lives in a linux||darwin file because
// pingReply only exists on platforms that run a helper; the pure
// CheckHelperVersion tests in versioncheck_test.go are untagged.
func TestPingReplyRoundTrip(t *testing.T) {
	reply := pingReply()
	if err := CheckHelperVersion(reply.GetMessage()); err != nil {
		t.Fatalf("pingReply() output failed CheckHelperVersion: %v", err)
	}
}
