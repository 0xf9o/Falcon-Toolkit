package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorageOperations(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "falcon-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open database: %v", err)
	}
	defer db.Close()

	if err := db.AddScope("192.168.1.0/24", "include"); err != nil {
		t.Fatalf("AddScope failed: %v", err)
	}
	if err := db.AddScope("192.168.1.50", "exclude"); err != nil {
		t.Fatalf("AddScope exclude failed: %v", err)
	}

	rules, err := db.ListScope()
	if err != nil || len(rules) != 2 {
		t.Fatalf("expected 2 scope rules, got %d, err: %v", len(rules), err)
	}

	if err := db.AddTarget("192.168.1.10", "plc01.local", "ot,siemens"); err != nil {
		t.Fatalf("AddTarget failed: %v", err)
	}
	targets, err := db.ListTargets()
	if err != nil || len(targets) != 1 || targets[0].IP != "192.168.1.10" {
		t.Fatalf("unexpected target data: %+v, err: %v", targets, err)
	}

	obs := Observation{
		TargetIP:   "192.168.1.10",
		Port:       443,
		Proto:      "tcp",
		State:      "open",
		Service:    "TLS",
		Banner:     "CN=plc01.local",
		CertSHA256: "abcdef0123456789",
		ProbedAt:   time.Now().UTC(),
	}
	if err := db.SaveObservation(obs); err != nil {
		t.Fatalf("SaveObservation failed: %v", err)
	}

	obsList, err := db.ListObservations()
	if err != nil || len(obsList) != 1 || obsList[0].CertSHA256 != "abcdef0123456789" {
		t.Fatalf("unexpected observations: %+v, err: %v", obsList, err)
	}

	if _, err := db.SaveBaseline("snap1", `{"name":"snap1"}`); err != nil {
		t.Fatalf("SaveBaseline failed: %v", err)
	}
	rec, err := db.GetBaseline("snap1")
	if err != nil || rec.Name != "snap1" {
		t.Fatalf("GetBaseline failed: %v", err)
	}

	if err := db.SaveL2Link(L2Link{
		LocalIP:      "192.168.1.10",
		RemoteDevice: "SW-OT-01",
		RemotePort:   "Gi1/0/2",
		VLANID:       20,
		Proto:        "lldp",
	}); err != nil {
		t.Fatalf("SaveL2Link failed: %v", err)
	}
	links, err := db.ListL2Links()
	if err != nil || len(links) != 1 || links[0].VLANID != 20 {
		t.Fatalf("unexpected l2 links: %+v, err: %v", links, err)
	}
}

func TestWorkspaceManagerIsolation(t *testing.T) {
	tmpDir := t.TempDir()
	wm := NewWorkspaceManager(filepath.Join(tmpDir, "workspaces"))

	if _, err := wm.Create("../escape"); err == nil {
		t.Fatalf("expected path traversal workspace name to be rejected")
	}

	if _, err := wm.Create("default"); err != nil {
		t.Fatalf("create default failed: %v", err)
	}
	if _, err := wm.Create("ot-plant-a"); err != nil {
		t.Fatalf("create ot-plant-a failed: %v", err)
	}

	_, dbA, err := wm.Use("ot-plant-a")
	if err != nil {
		t.Fatalf("use ot-plant-a failed: %v", err)
	}
	_ = dbA.AddTarget("10.99.1.5", "plc-a", "ot")
	_ = dbA.Close()

	_, dbDef, err := wm.Use("default")
	if err != nil {
		t.Fatalf("use default failed: %v", err)
	}
	defTargets, _ := dbDef.ListTargets()
	_ = dbDef.Close()

	if len(defTargets) != 0 {
		t.Fatalf("expected isolated default workspace to have 0 targets, got %d", len(defTargets))
	}

	list, err := wm.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 workspaces, got %d, err: %v", len(list), err)
	}

	if err := wm.Delete("ot-plant-a"); err != nil {
		t.Fatalf("delete ot-plant-a failed: %v", err)
	}
}
