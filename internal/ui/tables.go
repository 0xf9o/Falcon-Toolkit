package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

var (
	thStyle = lipgloss.NewStyle().
		Bold(true).
		Foreground(ColorElectric).
		Background(ColorDarkLight).
		Padding(0, 1)

	tdStyle = lipgloss.NewStyle().
		Foreground(ColorWhite).
		Padding(0, 1)

	tdMuted = lipgloss.NewStyle().
		Foreground(ColorSubtle).
		Padding(0, 1)
)

// RenderTargetsTable prints a styled table of assessment targets.
func RenderTargetsTable(targets []storage.Target) string {
	if len(targets) == 0 {
		return MutedStyle.Render("  No targets currently registered. Use 'target add <ip/cidr>' to add targets.\n")
	}

	var sb strings.Builder
	sb.WriteString("\n")

	// Header
	header := fmt.Sprintf("  %-18s %-24s %-12s %-16s %-18s",
		thStyle.Render("TARGET IP"),
		thStyle.Render("HOSTNAME"),
		thStyle.Render("STATUS"),
		thStyle.Render("TAGS"),
		thStyle.Render("LAST SEEN"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("─", 92) + "\n")

	// Rows
	for _, t := range targets {
		statusBadge := Badge("PENDING", ColorMuted, ColorWhite)
		switch t.Status {
		case "active", "scanned":
			statusBadge = Badge(strings.ToUpper(t.Status), ColorGreen, ColorDark)
		case "unresponsive":
			statusBadge = Badge("DEAD", ColorRed, ColorWhite)
		}

		lastSeen := t.LastSeen.Format("2006-01-02 15:04")
		if t.LastSeen.IsZero() {
			lastSeen = "never"
		}

		row := fmt.Sprintf("  %-18s %-24s %-12s %-16s %-18s",
			tdStyle.Render(t.IP),
			tdMuted.Render(truncate(t.Hostname, 22)),
			statusBadge,
			tdMuted.Render(truncate(t.Tags, 14)),
			tdMuted.Render(lastSeen),
		)
		sb.WriteString(row + "\n")
	}

	sb.WriteString("  " + strings.Repeat("─", 92) + "\n")
	sb.WriteString(fmt.Sprintf("  Total Registered Targets: %d\n\n", len(targets)))
	return sb.String()
}

// RenderScopeTable prints active operational scope rules.
func RenderScopeTable(rules []storage.ScopeRule) string {
	if len(rules) == 0 {
		return MutedStyle.Render("  No scope rules configured. (Toolkit is running in permissive mode)\n")
	}

	var sb strings.Builder
	sb.WriteString("\n")

	header := fmt.Sprintf("  %-28s %-16s %-16s %-20s",
		thStyle.Render("CIDR / PATTERN"),
		thStyle.Render("RULE TYPE"),
		thStyle.Render("ENFORCEMENT"),
		thStyle.Render("ESTABLISHED"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("─", 84) + "\n")

	for _, r := range rules {
		typeBadge := BadgeScopeIn()
		if strings.EqualFold(r.RuleType, "exclude") {
			typeBadge = BadgeScopeOut()
		}

		created := r.CreatedAt.Format("2006-01-02 15:04")
		row := fmt.Sprintf("  %-28s %-16s %-16s %-20s",
			tdStyle.Render(r.Pattern),
			typeBadge,
			tdStyle.Render("HARD GUARD"),
			tdMuted.Render(created),
		)
		sb.WriteString(row + "\n")
	}

	sb.WriteString("  " + strings.Repeat("─", 84) + "\n")
	sb.WriteString(fmt.Sprintf("  Total Operational Rules: %d\n\n", len(rules)))
	return sb.String()
}

// RenderMatrixTable formats the reachability matrix / open port findings.
func RenderMatrixTable(obsList []storage.Observation) string {
	if len(obsList) == 0 {
		return MutedStyle.Render("  Reachability matrix is empty. Run 'run audit' or 'run probe' to interrogate targets.\n")
	}

	var sb strings.Builder
	sb.WriteString("\n")

	header := fmt.Sprintf("  %-18s %-10s %-8s %-16s %-10s %-32s",
		thStyle.Render("TARGET IP"),
		thStyle.Render("PORT"),
		thStyle.Render("PROTO"),
		thStyle.Render("SERVICE"),
		thStyle.Render("STATE"),
		thStyle.Render("DETAILS / BANNER"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("─", 98) + "\n")

	for _, o := range obsList {
		portStr := fmt.Sprintf("%d", o.Port)
		stateBadge := Badge("OPEN", ColorGreen, ColorDark)
		if o.State != "open" {
			stateBadge = Badge(strings.ToUpper(o.State), ColorAmber, ColorDark)
		}

		// Service badge or highlight
		serviceText := o.Service
		switch strings.ToLower(o.Service) {
		case "modbus-tcp", "modbus", "siemens-s7", "s7", "bacnet/ip", "bacnet", "ethernet/ip", "enip", "opc-ua", "dnp3", "iec-104", "mqtt", "mqtt-tls":
			serviceText = BadgeOT(o.Service)
		}

		row := fmt.Sprintf("  %-18s %-10s %-8s %-16s %-10s %-32s",
			tdStyle.Render(o.TargetIP),
			tdStyle.Render(portStr),
			tdMuted.Render(strings.ToUpper(o.Proto)),
			serviceText,
			stateBadge,
			tdMuted.Render(truncate(o.Banner, 30)),
		)
		sb.WriteString(row + "\n")
	}

	sb.WriteString("  " + strings.Repeat("─", 98) + "\n")
	sb.WriteString(fmt.Sprintf("  Matrix Service Observations: %d\n\n", len(obsList)))
	return sb.String()
}

// RenderIdentitiesTable formats fused identity records.
func RenderIdentitiesTable(identities []storage.Identity) string {
	if len(identities) == 0 {
		return MutedStyle.Render("  No correlated identities available. Probe targets to collect telemetry.\n")
	}

	var sb strings.Builder
	sb.WriteString("\n")

	header := fmt.Sprintf("  %-16s %-18s %-20s %-22s %-14s",
		thStyle.Render("PRIMARY IP"),
		thStyle.Render("MAC ADDRESS"),
		thStyle.Render("HOST / NETBIOS"),
		thStyle.Render("DOMAIN / OS"),
		thStyle.Render("CONFIDENCE"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("─", 94) + "\n")

	for _, idn := range identities {
		hostNetBIOS := idn.Hostname
		if idn.NetBIOSName != "" && idn.NetBIOSName != idn.Hostname {
			hostNetBIOS = fmt.Sprintf("%s [%s]", idn.Hostname, idn.NetBIOSName)
		}

		domainOS := idn.Domain
		if idn.OSInfo != "" {
			domainOS = fmt.Sprintf("%s (%s)", idn.Domain, truncate(idn.OSInfo, 14))
		}

		confColor := ColorGreen
		if idn.Confidence == "MEDIUM" {
			confColor = ColorAmber
		} else if idn.Confidence == "LOW" {
			confColor = ColorMuted
		}
		confBadge := Badge(idn.Confidence, confColor, ColorDark)

		row := fmt.Sprintf("  %-16s %-18s %-20s %-22s %-14s",
			tdStyle.Render(idn.PrimaryIP),
			tdMuted.Render(fallback(idn.MACAddress, "unknown")),
			tdStyle.Render(truncate(hostNetBIOS, 18)),
			tdMuted.Render(truncate(domainOS, 20)),
			confBadge,
		)
		sb.WriteString(row + "\n")
	}

	sb.WriteString("  " + strings.Repeat("─", 94) + "\n")
	sb.WriteString(fmt.Sprintf("  Total Fused Identities: %d\n\n", len(identities)))
	return sb.String()
}

// RenderGraphPathTable formats an attack exposure path.
func RenderGraphPathTable(path *engine.AttackPathResult) string {
	if path == nil || len(path.Steps) == 0 {
		return MutedStyle.Render("  No attack exposure path found between selected endpoints.\n")
	}

	var sb strings.Builder
	sb.WriteString("\n")

	summary := fmt.Sprintf("  Path: %s -> %s  |  Total Exposure Weight: %.2f  |  Hops: %d\n",
		path.SourceID, path.TargetID, path.TotalWeight, path.HopCount)
	sb.WriteString(HeaderStyle.Render(summary))

	header := fmt.Sprintf("  %-6s %-24s %-24s %-18s %-12s",
		thStyle.Render("HOP"),
		thStyle.Render("FROM NODE"),
		thStyle.Render("TO NODE"),
		thStyle.Render("RELATIONSHIP"),
		thStyle.Render("WEIGHT"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("─", 88) + "\n")

	for i, step := range path.Steps {
		fromLabel := step.FromNode.ID
		if step.FromNode.Label != "" {
			fromLabel = step.FromNode.Label
		}
		toLabel := step.ToNode.ID
		if step.ToNode.Label != "" {
			toLabel = step.ToNode.Label
		}

		row := fmt.Sprintf("  %-6s %-24s %-24s %-18s %-12s",
			tdStyle.Render(fmt.Sprintf("#%d", i+1)),
			tdStyle.Render(truncate(fromLabel, 22)),
			tdStyle.Render(truncate(toLabel, 22)),
			Badge(strings.ToUpper(step.Rel), ColorAccent, ColorWhite),
			tdMuted.Render(fmt.Sprintf("%.1f", step.Weight)),
		)
		sb.WriteString(row + "\n")
	}

	sb.WriteString("  " + strings.Repeat("─", 88) + "\n\n")
	return sb.String()
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max-2] + ".."
	}
	return s
}

// DryRunSummary encapsulates parameters for a safe dry-run assessment.
type DryRunSummary struct {
	InScopeCount     int
	DroppedCount     int
	ProfileName      string
	Workers          int
	Rate             float64
	Protocols        []string
}

// RenderDryRunCard formats a prominent OT-safety simulation card.
func RenderDryRunCard(summary DryRunSummary) string {
	safetyBadge := Badge("DRY-RUN ONLY — ZERO PACKETS SENT", ColorAmber, ColorDark)
	profileBadge := Badge(strings.ToUpper(summary.ProfileName), ColorTeal, ColorDark)

	var sb strings.Builder
	sb.WriteString("\n")
	sb.WriteString("  " + safetyBadge + "  " + profileBadge + "\n\n")

	protoLines := wrapList(summary.Protocols, 58, "                       ")

	content := fmt.Sprintf(
		"  Scope Evaluation:    %s in-scope targets  |  %s dropped out-of-scope\n"+
			"  Speed Profile:       %s (%d workers, %.0f packets/sec max)\n"+
			"  Handshakers Ready:   %s\n"+
			"  Network Safety:      [+] Zero sockets allocated. No packets dispatched.",
		SuccessStyle.Render(fmt.Sprintf("%d", summary.InScopeCount)),
		WarningStyle.Render(fmt.Sprintf("%d", summary.DroppedCount)),
		summary.ProfileName, summary.Workers, summary.Rate,
		protoLines,
	)

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorAmber).
		Padding(1, 2).
		Render(content)

	sb.WriteString(box + "\n\n")
	return sb.String()
}

func wrapList(items []string, maxWidth int, indent string) string {
	if len(items) == 0 {
		return "none"
	}
	var lines []string
	cur := ""
	for _, it := range items {
		cand := it
		if cur != "" {
			cand = cur + ", " + it
		}
		if len(cand) > maxWidth && cur != "" {
			lines = append(lines, cur+",")
			cur = it
		} else {
			cur = cand
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return strings.Join(lines, "\n"+indent)
}

// DoctorCheck represents a single pre-flight diagnostic result.
type DoctorCheck struct {
	Component string
	Status    string // "PASS", "WARN", "FAIL"
	Details   string
}

// RenderDoctorTable renders pre-flight system diagnostics.
func RenderDoctorTable(checks []DoctorCheck) string {
	var sb strings.Builder
	sb.WriteString("\n")

	header := fmt.Sprintf("  %-24s %-12s %-48s",
		thStyle.Render("SYSTEM COMPONENT"),
		thStyle.Render("STATUS"),
		thStyle.Render("DIAGNOSTIC DETAILS"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("─", 88) + "\n")

	for _, c := range checks {
		statusBadge := Badge("PASS", ColorGreen, ColorDark)
		switch c.Status {
		case "WARN":
			statusBadge = Badge("WARN", ColorAmber, ColorDark)
		case "FAIL":
			statusBadge = Badge("FAIL", ColorRed, ColorWhite)
		}

		row := fmt.Sprintf("  %-24s %-12s %-48s",
			tdStyle.Render(c.Component),
			statusBadge,
			tdMuted.Render(c.Details),
		)
		sb.WriteString(row + "\n")
	}

	sb.WriteString("  " + strings.Repeat("─", 88) + "\n\n")
	return sb.String()
}

// RenderManifestBox displays a cryptographic SHA-256 confirmation card.
func RenderManifestBox(reportFile, manifestFile, sha256Hex string) string {
	badge := Badge("EVIDENCE INTEGRITY MANIFEST", ColorGreen, ColorDark)

	content := fmt.Sprintf(
		"%s\n\n"+
			"  Report File:    %s\n"+
			"  SHA-256 Hash:   %s\n"+
			"  Manifest File:  %s",
		badge,
		reportFile,
		SuccessStyle.Render(sha256Hex),
		manifestFile,
	)

	return "\n" + lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorGreen).
		Padding(1, 2).
		Render(content) + "\n\n"
}

func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}


// RenderWorkspacesTable formats isolated workspaces.
func RenderWorkspacesTable(workspaces []storage.WorkspaceInfo) string {
	if len(workspaces) == 0 {
		return MutedStyle.Render("  No workspaces found. Use 'ws create <name>' to create one.\n")
	}

	var sb strings.Builder
	sb.WriteString("\n")
	header := fmt.Sprintf("  %-22s %-10s %-36s %-18s",
		thStyle.Render("WORKSPACE"),
		thStyle.Render("STATE"),
		thStyle.Render("DATABASE PATH"),
		thStyle.Render("CREATED"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("-", 90) + "\n")

	for _, ws := range workspaces {
		state := Badge("IDLE", ColorMuted, ColorWhite)
		if ws.Active {
			state = Badge("ACTIVE", ColorGreen, ColorDark)
		}
		created := ws.CreatedAt.Format("2006-01-02 15:04")
		if ws.CreatedAt.IsZero() {
			created = "-"
		}
		sb.WriteString(fmt.Sprintf("  %-22s %-10s %-36s %-18s\n",
			tdStyle.Render(ws.Name),
			state,
			tdMuted.Render(truncate(ws.DBPath, 34)),
			tdMuted.Render(created),
		))
	}
	sb.WriteString("  " + strings.Repeat("-", 90) + "\n\n")
	return sb.String()
}

// RenderDriftReport formats behavioral drift findings against a baseline.
func RenderDriftReport(rep *engine.DriftReport) string {
	if rep == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n")
	sb.WriteString(HeaderStyle.Render(fmt.Sprintf("[*] Behavioral Drift vs Baseline %q (Total Anomalies: %d)", rep.BaselineName, rep.TotalDrifts)) + "\n")

	if rep.TotalDrifts == 0 {
		sb.WriteString("  " + FormatSuccess("No behavioral drift detected against baseline.") + "\n\n")
		return sb.String()
	}

	for _, ip := range rep.RogueHosts {
		sb.WriteString("  " + FormatWarning(fmt.Sprintf("ROGUE HOST: %s", ip)) + "\n")
	}
	for _, ip := range rep.MissingHosts {
		sb.WriteString("  " + FormatInfo(fmt.Sprintf("MISSING HOST: %s", ip)) + "\n")
	}
	for _, pc := range rep.OpenedPorts {
		sb.WriteString("  " + FormatWarning(fmt.Sprintf("PORT OPENED: %s:%d/%s (%s)", pc.IP, pc.Port, pc.Proto, pc.Service)) + "\n")
	}
	for _, pc := range rep.ClosedPorts {
		sb.WriteString("  " + FormatInfo(fmt.Sprintf("PORT CLOSED: %s:%d/%s (%s)", pc.IP, pc.Port, pc.Proto, pc.Service)) + "\n")
	}
	for _, mc := range rep.MACChanges {
		sb.WriteString("  " + FormatError(fmt.Sprintf("MAC CHANGED: %s (%s -> %s)", mc.IP, mc.OldMAC, mc.NewMAC)) + "\n")
	}
	for _, tc := range rep.TLSCertChanges {
		sb.WriteString("  " + FormatError(fmt.Sprintf("TLS CERT CHANGED: %s:%d (%s -> %s)", tc.IP, tc.Port, truncate(tc.OldSHA256, 14), truncate(tc.NewSHA256, 14))) + "\n")
	}
	sb.WriteString("\n")
	return sb.String()
}

// RenderChokePointsTable displays IT-to-OT pivot choke points detected in the attack graph.
func RenderChokePointsTable(chokes []engine.GraphNode) string {
	if len(chokes) == 0 {
		return MutedStyle.Render("  No IT-to-OT pivot choke points flagged.\n\n")
	}
	var sb strings.Builder
	sb.WriteString("\n")
	header := fmt.Sprintf("  %-24s %-10s %-52s",
		thStyle.Render("PIVOT / CHOKE NODE"),
		thStyle.Render("ZONE"),
		thStyle.Render("DETECTION REASON"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("-", 90) + "\n")
	for _, n := range chokes {
		sb.WriteString(fmt.Sprintf("  %-24s %-10s %-52s\n",
			tdStyle.Render(truncate(n.Label, 22)),
			Badge("PIVOT", ColorAmber, ColorDark),
			tdMuted.Render(truncate(n.ChokeReason, 50)),
		))
	}
	sb.WriteString("  " + strings.Repeat("-", 90) + "\n\n")
	return sb.String()
}

// RenderCompromiseSimulation renders What-If compromise blast radius results.
func RenderCompromiseSimulation(sim *engine.CompromiseSimulation) string {
	if sim == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n")
	sb.WriteString(HeaderStyle.Render(fmt.Sprintf("[!] Compromise Blast Radius: %s (%.1f%% Host Reachability)", sim.CompromisedIP, sim.BlastRadiusPct)) + "\n")
	sb.WriteString(fmt.Sprintf("  Reachable Hosts (%d):      %s\n", len(sim.ReachableAssets), fallback(strings.Join(sim.ReachableAssets, ", "), "none")))
	sb.WriteString(fmt.Sprintf("  Critical OT Assets (%d):   %s\n", len(sim.CriticalOTAssets), fallback(strings.Join(sim.CriticalOTAssets, ", "), "none")))
	if len(sim.ChokePointsCrossed) > 0 {
		sb.WriteString(fmt.Sprintf("  Choke Points Crossed:     %s\n", strings.Join(sim.ChokePointsCrossed, ", ")))
	}
	for _, p := range sim.ShortestPaths {
		sb.WriteString(fmt.Sprintf("  -> Path to %s (weight %.1f, %d hops): %s\n",
			p.TargetID, p.TotalWeight, p.HopCount, strings.Join(p.PathNodes, " -> ")))
	}
	sb.WriteString("\n")
	return sb.String()
}

// RenderBlockSimulation renders What-If firewall containment simulation results.
func RenderBlockSimulation(res *engine.BlockSimulationResult) string {
	if res == nil {
		return ""
	}
	content := fmt.Sprintf(
		"Rule Simulated:     %s -> %s (port %d/%s)\n"+
			"Baseline Paths:     %d\n"+
			"Remaining Paths:    %d\n"+
			"Blocked Paths:      %d\n"+
			"Risk Reduction:     %.1f%%",
		res.Rule.SrcCIDR, res.Rule.DstCIDR, res.Rule.Port, res.Rule.Proto,
		res.BaselineReachablePaths, res.RemainingReachablePaths, res.BlockedPathsCount, res.RiskReductionPct,
	)
	return "\n" + lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorGreen).
		Padding(1, 2).
		Render(content) + "\n\n"
}

// RenderRulesTable renders loaded YAML signature rules.
func RenderRulesTable(rules []engine.SignatureRule) string {
	if len(rules) == 0 {
		return MutedStyle.Render("  No YAML signature rules loaded.\n")
	}
	var sb strings.Builder
	sb.WriteString("\n")
	header := fmt.Sprintf("  %-26s %-8s %-10s %-16s %-26s",
		thStyle.Render("RULE ID"),
		thStyle.Render("CAT"),
		thStyle.Render("SEVERITY"),
		thStyle.Render("PROTOCOL"),
		thStyle.Render("NAME"),
	)
	sb.WriteString(header + "\n")
	sb.WriteString("  " + strings.Repeat("-", 90) + "\n")
	for _, r := range rules {
		catBadge := Badge(strings.ToUpper(r.Category), ColorAccent, ColorWhite)
		if r.IsOT {
			catBadge = Badge("OT", ColorTeal, ColorDark)
		}
		sb.WriteString(fmt.Sprintf("  %-26s %-8s %-10s %-16s %-26s\n",
			tdStyle.Render(truncate(r.ID, 24)),
			catBadge,
			tdMuted.Render(strings.ToUpper(r.Severity)),
			tdMuted.Render(r.Protocol),
			tdMuted.Render(truncate(r.Name, 24)),
		))
	}
	sb.WriteString("  " + strings.Repeat("-", 90) + "\n\n")
	return sb.String()
}
