package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxFailureLines caps how many extracted failure lines are printed per cell.
const maxFailureLines = 40

// failureSummary is what extractFailures found in a go test log.
type failureSummary struct {
	Lines       []string // matching lines, in log order, capped at maxFailureLines
	Omitted     int      // matching lines beyond the cap
	FailedTests []string // unique test names from "--- FAIL:" lines, in log order
}

// extractFailures scans a whole `go test -v` log for the lines that explain a
// failure: test and subtest FAIL markers (indented under -v), package FAIL
// lines (including build failures), panics and timeouts, and TestMain's
// fatal setup errors (which exit before any test runs and so print no FAIL
// line for a test). The tail of the log alone often shows only passing tests
// that ran after the real failure.
func extractFailures(path string) (failureSummary, error) {
	var s failureSummary
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()

	seen := make(map[string]bool)
	r := bufio.NewReader(f)
	for {
		// ReadString has no line-length limit (unlike bufio.Scanner, which
		// stops silently on an over-long line).
		line, err := r.ReadString('\n')
		if line != "" {
			if name, ok := matchFailureLine(line); ok {
				if len(s.Lines) < maxFailureLines {
					s.Lines = append(s.Lines, strings.TrimRight(line, "\r\n"))
				} else {
					s.Omitted++
				}
				if name != "" && !seen[name] {
					seen[name] = true
					s.FailedTests = append(s.FailedTests, name)
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return s, nil
		}
		if err != nil {
			return s, err
		}
	}
}

// matchFailureLine reports whether line is a failure line, and for
// "--- FAIL: TestName (1.23s)" lines also returns the test name.
func matchFailureLine(line string) (testName string, ok bool) {
	t := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(t, "--- FAIL:"):
		fields := strings.Fields(strings.TrimPrefix(t, "--- FAIL:"))
		if len(fields) > 0 {
			testName = fields[0]
		}
		return testName, true
	case t == "FAIL", strings.HasPrefix(t, "FAIL\t"): // go test never uses "FAIL "
		return "", true
	case strings.HasPrefix(t, "panic:"),
		strings.Contains(t, "test timed out after"),
		strings.HasPrefix(t, "ERROR:"),
		strings.HasPrefix(t, "Failed to start shared privilege helper"):
		return "", true
	}
	return "", false
}

// printFailures prints the extracted failure lines for a failed cell to
// stderr (alongside printTail's output). Missing or unreadable logs are
// reported, not fatal.
func printFailures(path string, s failureSummary, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "  (could not scan %s for failures: %v)\n", path, err)
		return
	}
	if len(s.Lines) == 0 {
		fmt.Fprintf(os.Stderr, "  (no FAIL/panic/timeout lines found in %s)\n", path)
		return
	}
	fmt.Fprintf(os.Stderr, "  --- failure lines from %s ---\n", path)
	for _, l := range s.Lines {
		fmt.Fprintf(os.Stderr, "  %s\n", l)
	}
	if s.Omitted > 0 {
		fmt.Fprintf(os.Stderr, "  ... %d more failure line(s) omitted\n", s.Omitted)
	}
}

// hostNotReadyMarker starts the skip message of a test that could not run
// because the host lacks something every VM test needs: a usable backend, a
// reachable libvirtd, the abox binary. The e2e helpers print it (hostNotReady
// in e2e/helpers_test.go); the two strings must stay the same.
const hostNotReadyMarker = "e2e host not ready: "

// cellOutcome is what a `go test -v` log that ended in success amounts to.
type cellOutcome int

const (
	// cellRan: tests ran and passed.
	cellRan cellOutcome = iota
	// cellSkipped: the run exercised nothing worth calling a pass.
	cellSkipped
	// cellEmpty: no test ran at all, for instance a --run pattern that matches
	// nothing. go test exits 0 for that.
	cellEmpty
)

// classifyCell decides whether a `go test -v` log that ended in success is a
// pass, and if not, why. A cell is skipped when:
//
//   - a test skipped because the base image is missing for this backend (the
//     matrix finds bases in any backend's directory, the tests only in their
//     own), or because the host is not ready (see hostNotReadyMarker). Tests
//     that need no VM still pass in such a cell, so passes do not outweigh it;
//   - or no test passed and at least one was skipped, in which case the reason
//     is the log line above the first SKIP marker.
//
// Only top-level results count. Subtests, and the results of the in-guest run
// that TestNestedHost echoes, are indented.
func classifyCell(path, base string) (outcome cellOutcome, reason string) {
	f, err := os.Open(path)
	if err != nil {
		return cellRan, ""
	}
	defer f.Close()

	missingBase := "Base image " + base + " not found"
	var prev string
	passed, skipped := false, false
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadString('\n')
		t := strings.TrimSpace(line)
		switch {
		case strings.Contains(t, missingBase):
			return cellSkipped, t[strings.Index(t, missingBase):]
		case strings.Contains(t, hostNotReadyMarker):
			return cellSkipped, t[strings.Index(t, hostNotReadyMarker)+len(hostNotReadyMarker):]
		case strings.HasPrefix(line, "--- PASS:"):
			passed = true
		case strings.HasPrefix(line, "--- SKIP:") && !skipped:
			skipped = true
			reason = prev
			// Drop the "file_test.go:123: " that t.Skip puts in front.
			if _, msg, ok := strings.Cut(reason, ".go:"); ok {
				if _, msg, ok = strings.Cut(msg, ": "); ok {
					reason = msg
				}
			}
			if reason == "" {
				reason = strings.TrimPrefix(t, "--- SKIP: ")
			}
		case t != "":
			prev = t
		}
		if err != nil {
			switch {
			case passed:
				return cellRan, ""
			case skipped:
				return cellSkipped, reason
			}
			return cellEmpty, "no test ran"
		}
	}
}
