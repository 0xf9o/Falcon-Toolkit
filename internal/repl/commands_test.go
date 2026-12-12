package repl

import (
	"path/filepath"
	"testing"

	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

func TestOperationalCommandsAndFlags(t *testing.T) {
	tmpDir := t.TempDir()
	wm := storage.NewWorkspaceManager(filepath.Join(tmpDir, "workspaces"))
	_, db, err := wm.OpenOrCreate("default")
	if err != nil {
		t.Fatalf("failed to open workspace: %v", err)
	}
	defer func() {
		if active := db; active != nil {
			_ = active.Close()
		}
	}()

	bus := engine.NewEventBus()
	defer bus.Close()
	rules, err := engine.LoadEmbeddedRules()
	if err != nil {
		t.Fatalf("LoadEmbeddedRules failed: %v", err)
	}

	guard := engine.NewScopeGuard(false)
	guard.SetEventBus(bus)
	graph := engine.NewAttackGraph()
	graph.SetEventBus(bus)
	fusion := engine.NewFusionEngine(db)
	fusion.SetEventBus(bus)

	reg := NewRegistry(wm, db, guard, graph, fusion, rules, bus)
	defer func() {
		if reg.ActiveDB() != nil && reg.ActiveDB() != db {
			_ = reg.ActiveDB().Close()
		}
	}()

	// 1. version & doctor with --json / --quiet
	if err := reg.Execute("version --json"); err != nil {
		t.Fatalf("version --json failed: %v", err)
	}
	if err := reg.Execute("doctor --quiet"); err != nil {
		t.Fatalf("doctor --quiet failed: %v", err)
	}

	// 2. Workspace create/use/list
	if err := reg.Execute("ws create plant-test"); err != nil {
		t.Fatalf("ws create failed: %v", err)
	}
	if err := reg.Execute("ws use plant-test"); err != nil {
		t.Fatalf("ws use failed: %v", err)
	}
	if reg.ActiveWorkspace() != "plant-test" {
		t.Fatalf("expected active workspace 'plant-test', got %q", reg.ActiveWorkspace())
	}

	// 3. Scope, Target, and Dry-run using adaptive profile & alias
	if err := reg.Execute("scope include 10.10.0.0/16"); err != nil {
		t.Fatalf("scope include failed: %v", err)
	}
	if err := reg.Execute("target add 10.10.1.5 plc-station ot"); err != nil {
		t.Fatalf("target add failed: %v", err)
	}
	if err := reg.Execute("s --profile adaptive --dry-run --jsonl"); err != nil {
		t.Fatalf("scan alias --dry-run failed: %v", err)
	}

	// 4. Baseline & Diff alias
	if err := reg.Execute("baseline save snap0"); err != nil {
		t.Fatalf("baseline save failed: %v", err)
	}
	if err := reg.Execute("d snap0 --json"); err != nil {
		t.Fatalf("diff alias failed: %v", err)
	}

	// 5. Simulate compromise, block, and firewall export
	if err := reg.Execute("sim compromise 10.10.1.5 --json"); err != nil {
		t.Fatalf("simulate compromise failed: %v", err)
	}
	if err := reg.Execute("simulate block 10.0.0.0/24 10.10.0.0/16 --port 502 --json"); err != nil {
		t.Fatalf("simulate block failed: %v", err)
	}
	if err := reg.Execute("export firewall --format iptables --src 10.0.0.0/24 --dst 10.10.0.0/16 --port 502 --quiet"); err != nil {
		t.Fatalf("export firewall failed: %v", err)
	}
	if err := reg.Execute("show rules --quiet"); err != nil {
		t.Fatalf("show rules failed: %v", err)
	}
}
