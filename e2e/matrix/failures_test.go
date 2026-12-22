package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeLog(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cell.log")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractFailures_SubtestsAndPackageFail(t *testing.T) {
	//nolint:dupword // real go test output repeats FAIL on consecutive lines
	log := `=== RUN   TestRestart
    helpers_test.go:142: Running: abox restart e2etest1
    restart_test.go:40: start failed
--- FAIL: TestRestart (12.00s)
=== RUN   TestSnapshotLifecycle
    --- FAIL: TestSnapshotLifecycle/revert (39.71s)
    --- PASS: TestSnapshotLifecycle/remove (0.25s)
--- FAIL: TestSnapshotLifecycle (233.40s)
=== RUN   TestLater
--- PASS: TestLater (1.00s)
FAIL
FAIL	github.com/sandialabs/abox/e2e	1823.866s
`
	s, err := extractFailures(writeLog(t, log))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"TestRestart", "TestSnapshotLifecycle/revert", "TestSnapshotLifecycle"}
	if !slices.Equal(s.FailedTests, want) {
		t.Errorf("FailedTests = %v, want %v", s.FailedTests, want)
	}
	if len(s.Lines) != 5 {
		t.Errorf("Lines = %d (%q), want 5", len(s.Lines), s.Lines)
	}
}

func TestExtractFailures_SetupErrorsPanicsTimeouts(t *testing.T) {
	log := `ERROR: abox binary is older than source
Failed to start shared privilege helper: boom
panic: test timed out after 45m0s
	running tests:
FAIL	github.com/sandialabs/abox/e2e [build failed]
ok	something else
`
	s, err := extractFailures(writeLog(t, log))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Lines) != 4 {
		t.Errorf("Lines = %q, want 4 matches", s.Lines)
	}
	if len(s.FailedTests) != 0 {
		t.Errorf("FailedTests = %v, want none", s.FailedTests)
	}
}

func TestExtractFailures_CapsLinesAndHandlesLongLines(t *testing.T) {
	var b strings.Builder
	b.WriteString(strings.Repeat("x", 200_000) + "\n") // longer than bufio.Scanner's default
	for i := range maxFailureLines + 5 {
		b.WriteString("--- FAIL: TestN" + string(rune('A'+i%26)) + " (0.00s)\n")
	}
	s, err := extractFailures(writeLog(t, b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Lines) != maxFailureLines || s.Omitted != 5 {
		t.Errorf("Lines=%d Omitted=%d, want %d and 5", len(s.Lines), s.Omitted, maxFailureLines)
	}
}

func TestExtractFailures_MissingFile(t *testing.T) {
	if _, err := extractFailures(filepath.Join(t.TempDir(), "nope.log")); err == nil {
		t.Error("expected error for missing log")
	}
}

func TestMatchFailureLine_IgnoresFailSpacePrefix(t *testing.T) {
	if _, ok := matchFailureLine("    helpers_test.go:10: FAIL to retry, continuing\n"); ok {
		t.Error("indented log line was matched")
	}
	if _, ok := matchFailureLine("FAIL to retry, continuing\n"); ok {
		t.Error(`"FAIL " prefix matched; go test only emits "FAIL" or "FAIL\t"`)
	}
}

func TestClassifyCell(t *testing.T) {
	tests := []struct {
		name, log, wantReason string
		want                  cellOutcome
	}{
		{
			name: "only test skipped",
			log: `Using external privilege helper
=== RUN   TestNestedHost
    nested_test.go:159: Base image ubuntu-20.04 not found - run 'abox base pull ubuntu-20.04' first
--- SKIP: TestNestedHost (0.04s)
PASS
ok  	github.com/sandialabs/abox/e2e	0.049s
`,
			want:       cellSkipped,
			wantReason: "Base image ubuntu-20.04 not found - run 'abox base pull ubuntu-20.04' first",
		},
		{
			name: "a skip among passes",
			log: `=== RUN   TestA
    a_test.go:1: not here
--- SKIP: TestA (0.00s)
=== RUN   TestB
--- PASS: TestB (1.00s)
PASS
`,
		},
		{
			name: "skipped subtest of a passing test",
			log: `=== RUN   TestA
    --- SKIP: TestA/ufw (0.00s)
--- PASS: TestA (1.00s)
PASS
`,
		},
		{
			name: "base missing, tests that need no VM pass",
			log: `=== RUN   TestInit
--- PASS: TestInit (0.04s)
=== RUN   TestDoctorExitCodes
    doctor_test.go:21: Base image ubuntu-20.04 not found - run 'abox base pull ubuntu-20.04' first
--- SKIP: TestDoctorExitCodes (0.00s)
PASS
`,
			want:       cellSkipped,
			wantReason: "Base image ubuntu-20.04 not found - run 'abox base pull ubuntu-20.04' first",
		},
		{
			// libvirtd stopped with virsh installed: every VM test skips, and the
			// one test that needs no VM still passes.
			name: "host not ready, a test that needs no VM passes",
			log: `=== RUN   TestHelperCrossUserRefusal
--- PASS: TestHelperCrossUserRefusal (0.02s)
=== RUN   TestLifecycle
    helpers_test.go:565: e2e host not ready: libvirt daemon not accessible - is libvirtd running?
--- SKIP: TestLifecycle (0.00s)
PASS
`,
			want:       cellSkipped,
			wantReason: "libvirt daemon not accessible - is libvirtd running?",
		},
		{
			// The in-guest run's results are echoed indented; they are not this
			// run's results.
			name: "only an echoed pass",
			log: `=== RUN   TestNestedHost
    nested_test.go:300: --- PASS: TestInGuestHostSmoke (40.00s)
    nested_test.go:159: not today
--- SKIP: TestNestedHost (0.04s)
PASS
`,
			want:       cellSkipped,
			wantReason: "not today",
		},
		{name: "no tests", log: "PASS\nok  \tpkg\t0.01s\n", want: cellEmpty, wantReason: "no test ran"},
		{
			name:       "run pattern matched nothing",
			log:        "testing: warning: no tests to run\nPASS\nok  \tpkg\t0.01s [no tests to run]\n",
			want:       cellEmpty,
			wantReason: "no test ran",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := classifyCell(writeLog(t, tt.log), "ubuntu-20.04")
			if got != tt.want || reason != tt.wantReason {
				t.Errorf("classifyCell = %v, %q; want %v, %q", got, reason, tt.want, tt.wantReason)
			}
		})
	}
}
