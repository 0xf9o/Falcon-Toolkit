package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// StatusInfo encapsulates current live engine metrics for the status bar.
type StatusInfo struct {
	Workspace     string
	ScopeIncludes int
	ScopeExcludes int
	TargetCount   int
	RuleCount     int
	DBPath        string
	ProfileName   string
	Concurrency   int
	RateLimit     float64
}

// RenderBanner returns a compact, executive-grade software header with a left accent bar.
func RenderBanner() string {
	brand := lipgloss.NewStyle().
		Bold(true).
		Foreground(ColorWhite).
		Render("FALCON") +
		" " +
		lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorFakconBlue).
			Render("TOOLKIT")

	verPill := lipgloss.NewStyle().
		Background(ColorAccent).
		Foreground(ColorWhite).
		Bold(true).
		Padding(0, 1).
		Render("v4.0.0")

	runtimeTag := lipgloss.NewStyle().
		Foreground(ColorTeal).
		Bold(true).
		Render("PURE-GO / ZERO-CGO")

	titleLine := fmt.Sprintf("%s   %s   %s", brand, verPill, runtimeTag)
	subtitleLine := lipgloss.NewStyle().
		Foreground(ColorSubtle).
		Render("Unified IT, Core Network & OT/ICS Security Assessment Engine")

	headerBlock := lipgloss.NewStyle().
		Border(lipgloss.ThickBorder(), false, false, false, true).
		BorderForeground(ColorFakconBlue).
		PaddingLeft(2).
		MarginTop(1).
		Render(titleLine + "\n" + subtitleLine)

	return headerBlock + "\n"
}

// RenderStatusBar renders an aligned two-column session telemetry card that avoids line wrapping.
func RenderStatusBar(status StatusInfo) string {
	wsName := status.Workspace
	if wsName == "" {
		wsName = "default"
	}
	profName := status.ProfileName
	if profName == "" {
		profName = "adaptive"
	}

	labelStyle := lipgloss.NewStyle().Foreground(ColorMuted).Width(11)
	valPrimary := lipgloss.NewStyle().Foreground(ColorWhite).Bold(true).Width(27)
	valAccent := lipgloss.NewStyle().Foreground(ColorElectric).Bold(true).Width(27)
	valGreen := lipgloss.NewStyle().Foreground(ColorGreen).Bold(true).Width(27)
	valSubtle := lipgloss.NewStyle().Foreground(ColorSubtle).Width(27)

	scopeVal := fmt.Sprintf("+%d include / -%d exclude", status.ScopeIncludes, status.ScopeExcludes)
	profileVal := fmt.Sprintf("%s (%dw / %.0f rps)", profName, status.Concurrency, status.RateLimit)
	targetVal := fmt.Sprintf("%d registered", status.TargetCount)
	rulesVal := fmt.Sprintf("%d embedded (IT/Net/OT)", status.RuleCount)
	dbVal := compactPath(status.DBPath, 26)

	row1 := lipgloss.JoinHorizontal(lipgloss.Top,
		labelStyle.Render("Workspace"), valAccent.Render(wsName),
		"  ",
		labelStyle.Render("Profile"), valPrimary.Render(profileVal),
	)
	row2 := lipgloss.JoinHorizontal(lipgloss.Top,
		labelStyle.Render("Scope"), valGreen.Render(scopeVal),
		"  ",
		labelStyle.Render("Rules"), valSubtle.Render(rulesVal),
	)
	row3 := lipgloss.JoinHorizontal(lipgloss.Top,
		labelStyle.Render("Targets"), valPrimary.Render(targetVal),
		"  ",
		labelStyle.Render("Store"), valSubtle.Render(dbVal),
	)

	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#334155")).
		Padding(0, 2).
		MarginTop(1).
		Render(row1 + "\n" + row2 + "\n" + row3)

	return card + "\n"
}

func compactPath(p string, max int) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "-"
	}
	if len(p) <= max {
		return p
	}
	if max <= 3 {
		return p[len(p)-max:]
	}
	return "..." + p[len(p)-(max-3):]
}

// RenderHelpCommand formats a REPL or CLI command item for help menus.
func RenderHelpCommand(cmd, args, desc string) string {
	cStyle := lipgloss.NewStyle().Bold(true).Foreground(ColorFakconBlue).Width(14)
	aStyle := lipgloss.NewStyle().Foreground(ColorSubtle).Width(32)
	dStyle := lipgloss.NewStyle().Foreground(ColorWhite)

	return fmt.Sprintf("  %s %s %s",
		cStyle.Render(cmd),
		aStyle.Render(args),
		dStyle.Render(desc),
	)
}

// RenderSectionTitle formats a section banner.
func RenderSectionTitle(title string) string {
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(ColorElectric).
		Border(lipgloss.NormalBorder(), false, false, true, false).
		BorderForeground(ColorAccent).
		MarginTop(1).
		MarginBottom(1).
		Render(fmt.Sprintf("[*] %s", strings.ToUpper(title)))
}
