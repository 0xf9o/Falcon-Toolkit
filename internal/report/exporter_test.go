package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

func TestReportGenerators(t *testing.T) {
	tmpDir, _ := os.MkdirTemp("", "falcon-report-test-*")
	defer os.RemoveAll(tmpDir)

	db, _ := storage.Open(filepath.Join(tmpDir, "test.db"))
	defer db.Close()

	_ = db.AddScope("10.0.0.0/24", "include")
	_ = db.AddTarget("10.0.0.5", "plc-modbus.plant", "ot")
	_ = db.SaveObservation(storage.Observation{
		TargetIP: "10.0.0.5",
		Port:     502,
		Proto:    "tcp",
		State:    "open",
		Service:  "Modbus-TCP",
		Banner:   "Vendor: Schneider | Modicon M340",
		ProbedAt: time.Now().UTC(),
	})
	_ = db.SaveIdentity(storage.Identity{
		PrimaryIP:  "10.0.0.5",
		Hostname:   "plc-modbus.plant",
		OSInfo:     "Schneider Firmware",
		Confidence: "HIGH",
		UpdatedAt:  time.Now().UTC(),
	})

	guard := engine.NewScopeGuard(false)
	_ = guard.LoadFromDB(db)

	graph := engine.NewAttackGraph()
	_ = graph.BuildFromStorage(db)

	exp := NewExporter(db, guard, graph)
	exp.SetProfile("ot-safe")

	// 1. JSON
	jsonPath := filepath.Join(tmpDir, "report.json")
	resJSON, err := exp.ExportJSON(jsonPath)
	if err != nil {
		t.Fatalf("ExportJSON failed: %v", err)
	}
	content, _ := os.ReadFile(jsonPath)
	if !strings.Contains(string(content), "Modbus-TCP") {
		t.Errorf("JSON report missing Modbus-TCP")
	}
	// Check manifest
	if resJSON.SHA256 == "" || resJSON.ManifestPath == "" {
		t.Errorf("manifest result incomplete: %+v", resJSON)
	}
	mContent, err := os.ReadFile(resJSON.ManifestPath)
	if err != nil {
		t.Fatalf("reading JSON manifest failed: %v", err)
	}
	var manifest EvidenceManifest
	_ = json.Unmarshal(mContent, &manifest)
	if manifest.FalconVersion != "v4.0.0" || manifest.ProfileUsed != "ot-safe" {
		t.Errorf("unexpected manifest data: %+v", manifest)
	}

	// 2. HTML
	htmlPath := filepath.Join(tmpDir, "report.html")
	resHTML, err := exp.ExportHTML(htmlPath)
	if err != nil {
		t.Fatalf("ExportHTML failed: %v", err)
	}
	content, _ = os.ReadFile(htmlPath)
	if !strings.Contains(string(content), "FALCON TOOLKIT") {
		t.Errorf("HTML report missing header brand")
	}
	if _, err := os.Stat(resHTML.ManifestPath); err != nil {
		t.Errorf("expected HTML companion manifest at %s", resHTML.ManifestPath)
	}

	// 3. Markdown
	mdPath := filepath.Join(tmpDir, "report.md")
	resMD, err := exp.ExportMarkdown(mdPath)
	if err != nil {
		t.Fatalf("ExportMarkdown failed: %v", err)
	}
	content, _ = os.ReadFile(mdPath)
	if !strings.Contains(string(content), "Schneider") {
		t.Errorf("Markdown report missing Schneider banner")
	}
	if _, err := os.Stat(resMD.ManifestPath); err != nil {
		t.Errorf("expected Markdown companion manifest at %s", resMD.ManifestPath)
	}

	// 4. CSV
	csvPath := filepath.Join(tmpDir, "matrix.csv")
	resCSV, err := exp.ExportCSV(csvPath)
	if err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}
	content, _ = os.ReadFile(csvPath)
	if !strings.Contains(string(content), "10.0.0.5,502,tcp,Modbus-TCP") {
		t.Errorf("CSV report missing observation row")
	}
	if _, err := os.Stat(resCSV.ManifestPath); err != nil {
		t.Errorf("expected CSV companion manifest at %s", resCSV.ManifestPath)
	}
}
