package tui

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func key(s string) tea.KeyPressMsg {
	switch s {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "pgup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp}
	case "home":
		return tea.KeyPressMsg{Code: tea.KeyHome}
	case "end":
		return tea.KeyPressMsg{Code: tea.KeyEnd}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	r := []rune(s)[0]
	return tea.KeyPressMsg{Code: r, Text: s}
}

func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func update(t *testing.T, m StepModel, msg tea.Msg) (StepModel, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	sm, ok := next.(StepModel)
	if !ok {
		t.Fatalf("Update returned %T, want StepModel", next)
	}
	return sm, cmd
}

func withLines(m StepModel, n int) StepModel {
	for i := range n {
		m.appendLogLine(fmt.Sprintf("line %d", i))
	}
	return m
}

func TestAllDone_HoldOnError(t *testing.T) {
	workErr := errors.New("provision failed")
	m := withLines(NewStepModel("test", nil, DoneConfig{HoldOnError: true}), 5)

	m, cmd := update(t, m, allDoneMsg{err: workErr})
	if isQuit(cmd) {
		t.Fatal("expected TUI to stay open on error when HoldOnError is set")
	}
	if !m.reviewing || !m.finished || !m.logExpanded {
		t.Errorf("reviewing=%v finished=%v logExpanded=%v, want all true", m.reviewing, m.finished, m.logExpanded)
	}

	// Scrolling keys must not quit while reviewing.
	m, cmd = update(t, m, key("up"))
	if isQuit(cmd) {
		t.Fatal("scroll key quit the TUI")
	}

	for _, k := range []string{"q", "esc", "ctrl+c"} {
		_, cmd := update(t, m, key(k))
		if !isQuit(cmd) {
			t.Errorf("%s did not quit while reviewing", k)
		}
	}
	// ctrl+c while reviewing keeps the original work error.
	m, _ = update(t, m, key("ctrl+c"))
	if !errors.Is(m.Err(), workErr) {
		t.Errorf("Err() = %v, want %v", m.Err(), workErr)
	}
}

func TestAllDone_QuitsImmediately(t *testing.T) {
	tests := []struct {
		name string
		hold bool
		err  error
	}{
		{"success with hold", true, nil},
		{"error without hold", false, errors.New("boom")},
		{"success without hold", false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewStepModel("test", nil, DoneConfig{HoldOnError: tt.hold})
			m, cmd := update(t, m, allDoneMsg{err: tt.err})
			if !isQuit(cmd) {
				t.Error("expected immediate quit")
			}
			if m.reviewing {
				t.Error("reviewing should be false")
			}
		})
	}
}

func TestCtrlCWhileRunning_Interrupts(t *testing.T) {
	m := NewStepModel("test", nil, DoneConfig{HoldOnError: true})
	m, cmd := update(t, m, key("ctrl+c"))
	if !isQuit(cmd) {
		t.Fatal("ctrl+c did not quit")
	}
	if m.Err() == nil || m.Err().Error() != "interrupted" {
		t.Errorf("Err() = %v, want interrupted", m.Err())
	}
}

func TestScrollClamping(t *testing.T) {
	m := withLines(NewStepModel("test", nil, DoneConfig{}), 25) // compact: 10 visible
	maxScroll := 25 - compactLogLines

	m, _ = update(t, m, key("up"))
	if m.scroll != 1 {
		t.Errorf("after up: scroll = %d, want 1", m.scroll)
	}
	m, _ = update(t, m, key("pgup"))
	if m.scroll != 1+compactLogLines {
		t.Errorf("after pgup: scroll = %d, want %d", m.scroll, 1+compactLogLines)
	}
	m, _ = update(t, m, key("pgup"))
	if m.scroll != maxScroll {
		t.Errorf("pgup past top: scroll = %d, want %d", m.scroll, maxScroll)
	}
	m, _ = update(t, m, key("end"))
	if m.scroll != 0 {
		t.Errorf("after end: scroll = %d, want 0", m.scroll)
	}
	m, _ = update(t, m, key("j"))
	if m.scroll != 0 {
		t.Errorf("down past bottom: scroll = %d, want 0", m.scroll)
	}
	m, _ = update(t, m, key("home"))
	if m.scroll != maxScroll {
		t.Errorf("after home: scroll = %d, want %d", m.scroll, maxScroll)
	}

	// Expanding the panel beyond the line count leaves nothing to scroll.
	m, _ = update(t, m, key("v"))
	if m.scroll != 0 {
		t.Errorf("after expand: scroll = %d, want 0", m.scroll)
	}
}

func TestScrollPinsWindowWhileLinesArrive(t *testing.T) {
	m := withLines(NewStepModel("test", nil, DoneConfig{}), 30)
	m, _ = update(t, m, key("pgup"))
	before := windowSlice(m.logLines, m.visibleLogLines(), m.scroll)

	m, _ = update(t, m, ProgressMsg{Line: "new line"})
	after := windowSlice(m.logLines, m.visibleLogLines(), m.scroll)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("window moved while scrolled:\nbefore %v\nafter  %v", before, after)
	}

	// At the bottom, new lines are followed.
	m, _ = update(t, m, key("end"))
	m, _ = update(t, m, ProgressMsg{Line: "newest"})
	tail := windowSlice(m.logLines, m.visibleLogLines(), m.scroll)
	if tail[len(tail)-1] != "newest" {
		t.Errorf("tail not followed: last line %q", tail[len(tail)-1])
	}
}

func TestWindowSlice(t *testing.T) {
	lines := []string{"a", "b", "c", "d", "e"}
	tests := []struct {
		n, scroll int
		want      []string
	}{
		{3, 0, []string{"c", "d", "e"}},
		{3, 1, []string{"b", "c", "d"}},
		{3, 2, []string{"a", "b", "c"}},
		{3, 4, []string{"a"}},
		{3, 99, []string{}},
		{3, -1, []string{"c", "d", "e"}},
		{10, 0, lines},
		{10, 2, []string{"a", "b", "c"}},
	}
	for _, tt := range tests {
		got := windowSlice(lines, tt.n, tt.scroll)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("windowSlice(n=%d, scroll=%d) = %v, want %v", tt.n, tt.scroll, got, tt.want)
		}
	}
	if got := windowSlice(nil, 10, 3); len(got) != 0 {
		t.Errorf("windowSlice(nil) = %v, want empty", got)
	}
}

func TestReviewingView(t *testing.T) {
	m := withLines(NewStepModel("test", nil, DoneConfig{HoldOnError: true}), 60)
	m, _ = update(t, m, allDoneMsg{err: errors.New("provision failed")})
	m, _ = update(t, m, key("pgup"))

	view := m.View().Content
	for _, want := range []string{"[q] quit", "output 1-40/60", "line 0", "Error: provision failed", "press q to exit"} {
		if !strings.Contains(view, want) {
			t.Errorf("view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "line 59") {
		t.Error("view shows tail line while scrolled up")
	}
}

func TestVisibleLogLines_FitsTerminalHeight(t *testing.T) {
	steps := []Step{{Name: "Create"}, {Name: "Start"}, {Name: "Provision"}}
	m := withLines(NewStepModel("test", steps, DoneConfig{HoldOnError: true}), 200)
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ = update(t, m, allDoneMsg{err: errors.New("provision failed")})

	got := m.visibleLogLines()
	if got >= expandedLogLines {
		t.Fatalf("visibleLogLines = %d, expected it to shrink below %d for a 24-row terminal", got, expandedLogLines)
	}
	rows := strings.Count(m.View().Content, "\n")
	if rows >= 24 {
		t.Errorf("view is %d rows, want < 24 so the top is not cut off", rows)
	}
	if !strings.Contains(m.View().Content, "[q] quit") {
		t.Error("panel header with key hints missing")
	}

	// Tiny terminals still get a minimal panel.
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: 5})
	if got := m.visibleLogLines(); got != minLogLines {
		t.Errorf("visibleLogLines on 5-row terminal = %d, want %d", got, minLogLines)
	}

	// Unknown height uses the configured panel size.
	m.height = 0
	if got := m.visibleLogLines(); got != expandedLogLines {
		t.Errorf("visibleLogLines with unknown height = %d, want %d", got, expandedLogLines)
	}
}

func TestRenderSteps_TruncatesLongDetail(t *testing.T) {
	long := "provision failed: exit status 1 (full log: /home/user/.local/share/abox/instances/dev/logs/provision.log)"
	m := NewStepModel("test", []Step{{Name: "Provision", Status: StepFailed, Detail: long}}, DoneConfig{})
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 60, Height: 40})

	var sb strings.Builder
	m.renderSteps(&sb, m.effectiveWidth())
	line := strings.TrimSuffix(sb.String(), "\n")
	if w := lipgloss.Width(line); w > 60 {
		t.Errorf("step row is %d cells wide, want <= 60: %q", w, line)
	}
	if !strings.Contains(line, "…") {
		t.Errorf("expected truncation marker in %q", line)
	}
}

func TestTruncateWidth(t *testing.T) {
	tests := []struct {
		s    string
		n    int
		want string
	}{
		{"hello", 10, "hello"},
		{"hello", 5, "hello"},
		{"hello", 4, "hel…"},
		{"hello", 1, ""},
		{"hello", -3, ""},
	}
	for _, tt := range tests {
		if got := truncateWidth(tt.s, tt.n); got != tt.want {
			t.Errorf("truncateWidth(%q, %d) = %q, want %q", tt.s, tt.n, got, tt.want)
		}
	}
}

func TestChromeLines_MatchesRenderedPanel(t *testing.T) {
	m := withLines(NewStepModel("test", []Step{{Name: "Step"}}, DoneConfig{}), 5)
	m, _ = update(t, m, tea.WindowSizeMsg{Width: 80, Height: 40})
	m.finished = true // successful finish hides the panel

	rows := strings.Count(m.View().Content, "\n")
	if got := m.chromeLines(); got != rows {
		t.Errorf("chromeLines = %d, rendered rows = %d", got, rows)
	}
}
