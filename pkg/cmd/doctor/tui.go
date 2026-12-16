package doctor

import (
	"fmt"
	"strings"

	"github.com/sandialabs/abox/internal/logutil"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmdutil"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// tuiModel is the Bubbletea model for the doctor TUI. It runs the same check
// registry as the plain runner (see registry.go), one phase per tea.Cmd; the
// shared runState is only ever mutated by the single in-flight phase command,
// so the pointer in the model is race-free.
type tuiModel struct {
	instanceName string
	diagramState *DiagramState
	results      []CheckResult
	phase        int
	done         bool
	err          error

	st *runState
}

// phaseDoneMsg carries one completed phase's results.
type phaseDoneMsg struct {
	phase   int
	results []CheckResult
}

// newTuiModel creates a new TUI model.
func newTuiModel(f *factory.Factory, instanceName string) tuiModel {
	return tuiModel{
		instanceName: instanceName,
		diagramState: NewDiagramState(),
		results:      []CheckResult{},
		st:           newRunState(f, instanceName),
		phase:        phaseHost,
	}
}

// Init starts the first phase of checks.
func (m tuiModel) Init() tea.Cmd {
	return runPhaseCmd(m.st, phaseHost)
}

// runPhaseCmd runs one registry phase in the background.
func runPhaseCmd(st *runState, phase int) tea.Cmd {
	return func() tea.Msg {
		return phaseDoneMsg{phase: phase, results: runPhase(st, phase)}
	}
}

// Update handles messages and updates the model.
func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		if m.done {
			return m, tea.Quit
		}
		switch msg.String() {
		case "ctrl+c", "q":
			return m, tea.Quit
		}

	case phaseDoneMsg:
		m.results = append(m.results, msg.results...)
		for _, r := range msg.results {
			m.updateDiagramStateByName(r.Name, r)
		}
		if m.st.aborted {
			m.err = m.st.loadErr
			m.done = true
			return m, tea.Quit
		}
		if msg.phase < lastPhase {
			m.phase = msg.phase + 1
			return m, runPhaseCmd(m.st, msg.phase+1)
		}
		m.done = true
		return m, nil
	}

	return m, nil
}

// View renders the current state.
func (m tuiModel) View() tea.View {
	var sb strings.Builder

	sb.WriteString(RenderDiagram(m.diagramState, m.instanceName, "filtered"))
	sb.WriteString("\n")

	// Show current phase
	if !m.done {
		if title, ok := phaseTitles[m.phase]; ok {
			fmt.Fprintf(&sb, "Running: %s...\n", title)
		}
	}

	// Show any errors
	if m.err != nil {
		errorStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
		sb.WriteString(errorStyle.Render(fmt.Sprintf("\nError: %s\n", logutil.SanitizeLine(m.err.Error()))))
	}

	// Show summary when done
	if m.done && m.err == nil {
		sb.WriteString(m.renderSummary())
	}

	if m.done {
		sb.WriteString("\nPress any key to exit\n")
	} else {
		sb.WriteString("\nPress q to quit\n")
	}

	v := tea.NewView(sb.String())
	v.AltScreen = true
	return v
}

func (m *tuiModel) updateDiagramStateByID(checkID CheckID, result CheckResult) {
	var status DiagramStatus
	switch kind(result) {
	case kindSkip:
		status = StatusSkip
	case kindPass:
		status = StatusOK
	case kindWarn:
		status = StatusWarn
	case kindFail:
		status = StatusFail
	}

	switch checkID {
	case CheckConfig:
		m.diagramState.Config = status
	case CheckVM:
		m.diagramState.VM = status
	case CheckBridge:
		m.diagramState.Bridge = status
	case CheckVMIP:
		// VM IP is not displayed in diagram, but tracked for flow control
	case CheckNames:
		// Resource-naming scheme is not displayed in diagram
	case CheckHostDisk:
		m.diagramState.DiskSpace = status
	case CheckDNSFilter:
		m.diagramState.DNSFilter = status
	case CheckHTTPFilter:
		m.diagramState.HTTPFilter = status
	case CheckDNSUpstream:
		m.diagramState.DNSUpstream = status
	case CheckSSH:
		m.diagramState.SSHConn = status
	case CheckGateway:
		m.diagramState.Gateway = status
	case CheckDNSResolve:
		m.diagramState.DNSResolve = status
	case CheckHTTPProxy:
		m.diagramState.HTTPProxy = status
	case CheckGuestDisk:
		m.diagramState.GuestDisk = status
	case CheckProxyEnv:
		m.diagramState.ProxyEnv = status
	case CheckDNSConfig:
		m.diagramState.DNSConfig = status
	case CheckHTTPUpstream:
		m.diagramState.HTTPUpstream = status
	case CheckEgress:
		// Fed by both egress checks (defined + enforced): keep the worse result
		// so a passing "defined" cannot paint over a failed "enforced".
		m.diagramState.Egress = worseStatus(m.diagramState.Egress, status)
	}
}

func (m *tuiModel) updateDiagramStateByName(name string, result CheckResult) {
	if checkID, ok := CheckIDFromName(name); ok {
		m.updateDiagramStateByID(checkID, result)
	}
}

func (m tuiModel) renderSummary() string {
	passed, failed, warned, skipped := CountResults(m.results)

	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	failStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("11"))

	var sb strings.Builder
	if failed == 0 {
		if warned > 0 {
			sb.WriteString(okStyle.Render("All checks passed") + warnStyle.Render(fmt.Sprintf(", %d warning(s).", warned)))
			sb.WriteString("\n\n")
		} else {
			return okStyle.Render("All checks passed.")
		}
	} else {
		sb.WriteString(failStyle.Render(fmt.Sprintf("%d check(s) failed", failed)))
		fmt.Fprintf(&sb, ", %d passed", passed)
		if warned > 0 {
			fmt.Fprintf(&sb, ", %d warning(s)", warned)
		}
		if skipped > 0 {
			fmt.Fprintf(&sb, ", %d skipped", skipped)
		}
		sb.WriteString(".\n\n")

		sb.WriteString("Failed checks:\n")
		m.writeResultList(&sb, kindFail)
	}

	if warned > 0 {
		sb.WriteString("Warnings:\n")
		m.writeResultList(&sb, kindWarn)
	}

	return sb.String()
}

// writeResultList appends the results of one kind with details and hints.
func (m tuiModel) writeResultList(sb *strings.Builder, k resultKind) {
	for _, r := range m.results {
		if kind(r) != k {
			continue
		}
		r = r.forDisplay()
		fmt.Fprintf(sb, "  - %s", r.Name)
		if r.Details != "" {
			fmt.Fprintf(sb, ": %s", r.Details)
		}
		sb.WriteString("\n")
		if r.Hint != "" {
			fmt.Fprintf(sb, "    Hint: %s\n", r.Hint)
		}
	}
}

// runDoctorTUI runs the doctor command with TUI.
func runDoctorTUI(f *factory.Factory, name string) error {
	// Cheap existence gate only, so a missing instance errors without the
	// AltScreen flashing. Everything else (parse/validation failures) surfaces
	// through checkConfig inside the TUI — one full load path, not two.
	if !config.Exists(name) {
		return fmt.Errorf("instance %q does not exist", name)
	}

	// The egress-enforcement check may acquire the privilege helper. Under the
	// bubbletea AltScreen an interactive sudo/pkexec prompt would corrupt the
	// display, so only non-interactive escalation (setuid/external/running
	// helper) is allowed; without one the check reports "could not verify".
	f.SetNonInteractivePrivilege(true)

	p := tea.NewProgram(newTuiModel(f, name))
	finalModel, err := p.Run()
	if err != nil {
		return err
	}

	m, ok := finalModel.(tuiModel)
	if !ok {
		return nil
	}
	if m.err != nil {
		return m.err
	}
	// Mirror the plain runner's exit-code contract, but only when the run
	// completed — quitting mid-run is not a diagnostic verdict.
	if m.done {
		if _, failed, _, _ := CountResults(m.results); failed > 0 {
			return &cmdutil.ErrSilent{}
		}
	}
	return nil
}
