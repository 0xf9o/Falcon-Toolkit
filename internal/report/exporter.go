package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

// ReportData consolidates all evidence and findings for reporting.
type ReportData struct {
	GeneratedAt time.Time             `json:"generated_at"`
	Version     string                `json:"version"`
	ScopeRules  []storage.ScopeRule   `json:"scope_rules"`
	Targets     []storage.Target      `json:"targets"`
	Matrix      []storage.Observation `json:"matrix"`
	Identities  []storage.Identity    `json:"identities"`
	GraphNodes  []engine.GraphNode    `json:"graph_nodes"`
	GraphEdges  []storage.GraphEdge   `json:"graph_edges"`
}

// EvidenceManifest represents a cryptographic audit companion for generated reports.
type EvidenceManifest struct {
	FalconVersion    string   `json:"falcon_version"`
	TimestampUTC     string   `json:"timestamp_utc"`
	ActiveScopeCIDRs []string `json:"active_scope_cidrs"`
	ProfileUsed      string   `json:"profile_used"`
	ReportFilename   string   `json:"report_filename"`
	SHA256           string   `json:"sha256"`
}

// ExportResult contains paths and cryptographic hash for an export operation.
type ExportResult struct {
	ReportPath   string `json:"report_path"`
	ManifestPath string `json:"manifest_path"`
	SHA256       string `json:"sha256"`
}

// Exporter orchestrates multi-format report generation.
type Exporter struct {
	db          *storage.DB
	guard       *engine.ScopeGuard
	graph       *engine.AttackGraph
	ProfileUsed string
}

// NewExporter creates a report exporter instance.
func NewExporter(db *storage.DB, guard *engine.ScopeGuard, graph *engine.AttackGraph) *Exporter {
	return &Exporter{
		db:          db,
		guard:       guard,
		graph:       graph,
		ProfileUsed: "adaptive",
	}
}

// SetProfile sets the speed profile name used during the assessment.
func (e *Exporter) SetProfile(profile string) {
	if strings.TrimSpace(profile) != "" {
		e.ProfileUsed = profile
	}
}

// Collect compiles a snapshot of current assessment data.
func (e *Exporter) Collect() (*ReportData, error) {
	rules, err := e.db.ListScope()
	if err != nil {
		return nil, err
	}

	targets, err := e.db.ListTargets()
	if err != nil {
		return nil, err
	}

	obs, err := e.db.ListObservations()
	if err != nil {
		return nil, err
	}

	identities, err := e.db.ListIdentities()
	if err != nil {
		return nil, err
	}

	_ = e.graph.BuildFromStorage(e.db)
	nodes, edges := e.graph.Snapshot()

	return &ReportData{
		GeneratedAt: time.Now().UTC(),
		Version:     "v4.0.0",
		ScopeRules:  rules,
		Targets:     targets,
		Matrix:      obs,
		Identities:  identities,
		GraphNodes:  nodes,
		GraphEdges:  edges,
	}, nil
}

func (e *Exporter) writeWithManifest(outFile string, raw []byte) (*ExportResult, error) {
	if err := writeOutputFile(outFile, raw); err != nil {
		return nil, fmt.Errorf("writing report file: %w", err)
	}

	hash := sha256.Sum256(raw)
	sha256Hex := hex.EncodeToString(hash[:])

	var cidrs []string
	if rules, err := e.db.ListScope(); err == nil {
		for _, r := range rules {
			cidrs = append(cidrs, fmt.Sprintf("%s (%s)", r.Pattern, strings.ToUpper(r.RuleType)))
		}
	}

	profile := e.ProfileUsed
	if profile == "" {
		profile = "adaptive"
	}

	manifest := EvidenceManifest{
		FalconVersion:    "v4.0.0",
		TimestampUTC:     time.Now().UTC().Format(time.RFC3339),
		ActiveScopeCIDRs: cidrs,
		ProfileUsed:      profile,
		ReportFilename:   filepath.Base(outFile),
		SHA256:           sha256Hex,
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshalling evidence manifest: %w", err)
	}

	manifestPath := outFile + ".manifest.json"
	if err := writeOutputFile(manifestPath, manifestBytes); err != nil {
		return nil, fmt.Errorf("writing evidence manifest: %w", err)
	}

	return &ExportResult{
		ReportPath:   outFile,
		ManifestPath: manifestPath,
		SHA256:       sha256Hex,
	}, nil
}

// ExportJSON generates structured JSON report with an integrity manifest.
func (e *Exporter) ExportJSON(outFile string) (*ExportResult, error) {
	data, err := e.Collect()
	if err != nil {
		return nil, err
	}

	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshalling json report: %w", err)
	}

	return e.writeWithManifest(outFile, raw)
}

// ExportMarkdown generates an executive & technical Markdown assessment report with a manifest.
func (e *Exporter) ExportMarkdown(outFile string) (*ExportResult, error) {
	data, err := e.Collect()
	if err != nil {
		return nil, err
	}

	var sb strings.Builder
	sb.WriteString("# Falcon ToolKit — Network & OT/ICS Assessment Report\n\n")
	sb.WriteString(fmt.Sprintf("**Generated:** %s | **Version:** %s\n\n",
		data.GeneratedAt.Format("2006-01-02 15:04:05 UTC"), data.Version))
	sb.WriteString("---\n\n")

	// Executive Summary
	sb.WriteString("## Executive Summary\n\n")
	sb.WriteString(fmt.Sprintf("- **Total In-Scope Targets:** %d\n", len(data.Targets)))
	sb.WriteString(fmt.Sprintf("- **Open Services / Reachability Findings:** %d\n", len(data.Matrix)))
	sb.WriteString(fmt.Sprintf("- **Fused Asset Identities:** %d\n", len(data.Identities)))
	sb.WriteString(fmt.Sprintf("- **Attack Graph Exposure Entities:** %d nodes, %d edges\n\n",
		len(data.GraphNodes), len(data.GraphEdges)))

	// Scope Boundaries
	sb.WriteString("## 1. Operational Scope Enforcement\n\n")
	if len(data.ScopeRules) == 0 {
		sb.WriteString("*No explicit scope rules were configured (Permissive mode).*\n\n")
	} else {
		sb.WriteString("| Pattern / CIDR | Rule Type | Status |\n")
		sb.WriteString("| :--- | :--- | :--- |\n")
		for _, r := range data.ScopeRules {
			sb.WriteString(fmt.Sprintf("| `%s` | %s | Enforced |\n", r.Pattern, strings.ToUpper(r.RuleType)))
		}
		sb.WriteString("\n")
	}

	// Target Inventory
	sb.WriteString("## 2. Target Inventory\n\n")
	if len(data.Targets) == 0 {
		sb.WriteString("*No targets evaluated.*\n\n")
	} else {
		sb.WriteString("| IP Address | Hostname | Status | Tags | Last Seen |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, t := range data.Targets {
			sb.WriteString(fmt.Sprintf("| `%s` | %s | %s | %s | %s |\n",
				t.IP, escapeMD(t.Hostname), t.Status, escapeMD(t.Tags), t.LastSeen.Format("2006-01-02 15:04")))
		}
		sb.WriteString("\n")
	}

	// Reachability Matrix
	sb.WriteString("## 3. Reachability Matrix & Service Telemetry\n\n")
	if len(data.Matrix) == 0 {
		sb.WriteString("*No open ports or services observed.*\n\n")
	} else {
		sb.WriteString("| Target | Port | Proto | Service | State | Details / Banner |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, m := range data.Matrix {
			sb.WriteString(fmt.Sprintf("| `%s` | %d | %s | **%s** | `%s` | %s |\n",
				m.TargetIP, m.Port, strings.ToUpper(m.Proto), m.Service, m.State, escapeMD(m.Banner)))
		}
		sb.WriteString("\n")
	}

	// Correlated Identities
	sb.WriteString("## 4. Fused Identity Records\n\n")
	if len(data.Identities) == 0 {
		sb.WriteString("*No identity records fused.*\n\n")
	} else {
		sb.WriteString("| Primary IP | MAC Address | Hostname / NetBIOS | Domain | OS / Vendor | Confidence |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, idn := range data.Identities {
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | %s | %s | %s | **%s** |\n",
				idn.PrimaryIP, idn.MACAddress, escapeMD(idn.Hostname), escapeMD(idn.Domain), escapeMD(idn.OSInfo), idn.Confidence))
		}
		sb.WriteString("\n")
	}

	return e.writeWithManifest(outFile, []byte(sb.String()))
}

// ExportCSV generates a CSV file of reachability matrix observations with a manifest.
func (e *Exporter) ExportCSV(outFile string) (*ExportResult, error) {
	data, err := e.Collect()
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	// Write CSV Header
	_ = w.Write([]string{"TargetIP", "Port", "Protocol", "Service", "State", "Banner", "ProbedAt"})

	for _, o := range data.Matrix {
		_ = w.Write([]string{
			o.TargetIP,
			fmt.Sprintf("%d", o.Port),
			o.Proto,
			o.Service,
			o.State,
			o.Banner,
			o.ProbedAt.Format(time.RFC3339),
		})
	}
	w.Flush()

	return e.writeWithManifest(outFile, buf.Bytes())
}

// ExportHTML produces a sleek, standalone dark-mode HTML assessment dashboard with a manifest.
func (e *Exporter) ExportHTML(outFile string) (*ExportResult, error) {
	data, err := e.Collect()
	if err != nil {
		return nil, err
	}

	var html bytes.Buffer
	html.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Falcon ToolKit — Assessment Report</title>
<style>
  :root {
    --bg-main: #0b0f19;
    --bg-card: #111827;
    --border: #1f2937;
    --text-primary: #f9fafb;
    --text-secondary: #9ca3af;
    --accent-blue: #00d2ff;
    --accent-cyan: #38bdf8;
    --accent-teal: #06b6d4;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #ef4444;
  }
  body {
    background-color: var(--bg-main);
    color: var(--text-primary);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
    margin: 0;
    padding: 30px;
  }
  .container { max-width: 1200px; margin: 0 auto; }
  .header {
    border-bottom: 1px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 30px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .brand { font-size: 26px; font-weight: bold; color: var(--accent-blue); letter-spacing: 1px; }
  .badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: bold;
    text-transform: uppercase;
  }
  .badge-ot { background: rgba(6, 182, 212, 0.15); color: var(--accent-teal); border: 1px solid var(--accent-teal); }
  .badge-open { background: rgba(16, 185, 129, 0.15); color: var(--green); border: 1px solid var(--green); }
  .badge-high { background: rgba(239, 68, 68, 0.15); color: var(--red); border: 1px solid var(--red); }
  .grid-stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 15px;
    margin-bottom: 30px;
  }
  .stat-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }
  .stat-label { font-size: 12px; color: var(--text-secondary); text-transform: uppercase; }
  .stat-value { font-size: 28px; font-weight: bold; color: var(--accent-cyan); margin-top: 5px; }
  .section {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 30px;
  }
  .section-title { font-size: 18px; font-weight: 600; color: var(--accent-cyan); margin-top: 0; margin-bottom: 15px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
  th { background: #161e2e; color: var(--text-secondary); padding: 10px 12px; border-bottom: 1px solid var(--border); }
  td { padding: 10px 12px; border-bottom: 1px solid var(--border); color: var(--text-primary); }
  tr:hover { background: rgba(255, 255, 255, 0.02); }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--accent-cyan); }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="brand">FALCON TOOLKIT</div>
      <div style="color: var(--text-secondary); font-size: 13px; margin-top: 4px;">Industrial OT/ICS Network Discovery & Attack Surface Framework</div>
    </div>
    <div style="text-align: right; font-size: 12px; color: var(--text-secondary);">
      <div>Report Generated: <strong>` + data.GeneratedAt.Format("2006-01-02 15:04:05 UTC") + `</strong></div>
      <div>Version: <span class="badge badge-ot">` + data.Version + `</span></div>
    </div>
  </div>

  <div class="grid-stats">
    <div class="stat-card">
      <div class="stat-label">Assessed Targets</div>
      <div class="stat-value">` + fmt.Sprintf("%d", len(data.Targets)) + `</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Open Services</div>
      <div class="stat-value">` + fmt.Sprintf("%d", len(data.Matrix)) + `</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Fused Identities</div>
      <div class="stat-value">` + fmt.Sprintf("%d", len(data.Identities)) + `</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Attack Surface Hops</div>
      <div class="stat-value">` + fmt.Sprintf("%d", len(data.GraphEdges)) + `</div>
    </div>
  </div>

  <div class="section">
    <div class="section-title">Reachability Matrix & Industrial Protocol Findings</div>
    <table>
      <thead>
        <tr>
          <th>Target</th>
          <th>Port</th>
          <th>Protocol</th>
          <th>Service</th>
          <th>State</th>
          <th>Banner / Telemetry Details</th>
        </tr>
      </thead>
      <tbody>`)

	for _, o := range data.Matrix {
		badgeClass := "badge-open"
		if strings.Contains(strings.ToLower(o.Service), "modbus") || strings.Contains(strings.ToLower(o.Service), "s7") || strings.Contains(strings.ToLower(o.Service), "bacnet") || strings.Contains(strings.ToLower(o.Service), "ethernet-ip") {
			badgeClass = "badge-ot"
		}
		html.WriteString(fmt.Sprintf(`
        <tr>
          <td><code>%s</code></td>
          <td><strong>%d</strong></td>
          <td>%s</td>
          <td><span class="badge %s">%s</span></td>
          <td><code>%s</code></td>
          <td>%s</td>
        </tr>`, o.TargetIP, o.Port, strings.ToUpper(o.Proto), badgeClass, o.Service, o.State, escapeHTML(o.Banner)))
	}

	html.WriteString(`
      </tbody>
    </table>
  </div>

  <div class="section">
    <div class="section-title">Fused Asset Identities & Fingerprints</div>
    <table>
      <thead>
        <tr>
          <th>Primary IP</th>
          <th>MAC Address</th>
          <th>Hostname / NetBIOS</th>
          <th>Domain</th>
          <th>OS / Industrial Vendor</th>
          <th>Confidence</th>
        </tr>
      </thead>
      <tbody>`)

	for _, idn := range data.Identities {
		confClass := "badge-open"
		if idn.Confidence == "AUTHORITATIVE" || idn.Confidence == "HIGH" {
			confClass = "badge-high"
		}
		html.WriteString(fmt.Sprintf(`
        <tr>
          <td><code>%s</code></td>
          <td><code>%s</code></td>
          <td>%s</td>
          <td>%s</td>
          <td>%s</td>
          <td><span class="badge %s">%s</span></td>
        </tr>`, idn.PrimaryIP, idn.MACAddress, escapeHTML(idn.Hostname), escapeHTML(idn.Domain), escapeHTML(idn.OSInfo), confClass, idn.Confidence))
	}

	html.WriteString(`
      </tbody>
    </table>
  </div>
</div>
</body>
</html>`)

	return e.writeWithManifest(outFile, html.Bytes())
}

func writeOutputFile(filePath string, data []byte) error {
	dir := filepath.Dir(filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return os.WriteFile(filePath, data, 0644)
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}
