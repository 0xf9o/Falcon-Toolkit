package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/falcon-toolkit/falcon/internal/storage"
)

func TestScopeGuardBoundaryAndEvent(t *testing.T) {
	bus := NewEventBus()
	defer bus.Close()
	subID, ch := bus.Subscribe(8)
	defer bus.Unsubscribe(subID)

	sg := NewScopeGuard(true)
	sg.SetEventBus(bus)

	if err := sg.AddRule("10.0.0.0/16", "include"); err != nil {
		t.Fatalf("AddRule include failed: %v", err)
	}
	if err := sg.AddRule("10.0.100.0/24", "exclude"); err != nil {
		t.Fatalf("AddRule exclude failed: %v", err)
	}
	if err := sg.AddRule("10.0.1.5", "exclude"); err != nil {
		t.Fatalf("AddRule single exclude failed: %v", err)
	}

	if err := sg.CheckAllowed("10.0.1.10"); err != nil {
		t.Errorf("expected 10.0.1.10 to be allowed, got error: %v", err)
	}
	if err := sg.CheckAllowed("10.0.1.5"); err == nil {
		t.Errorf("expected 10.0.1.5 to be excluded")
	}
	if err := sg.CheckAllowed("10.0.100.22"); err == nil {
		t.Errorf("expected 10.0.100.22 to be excluded")
	}
	if err := sg.CheckAllowed("192.168.1.1"); err == nil {
		t.Errorf("expected 192.168.1.1 to be out of scope")
	}

	select {
	case ev := <-ch:
		if ev.Type != EventScopeBlocked {
			t.Fatalf("expected %s event, got %s", EventScopeBlocked, ev.Type)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected scope.blocked event on EventBus")
	}
}

func TestEventBusPublishSubscribe(t *testing.T) {
	bus := NewEventBus()
	defer bus.Close()

	id1, ch1 := bus.Subscribe(2)
	id2, ch2 := bus.Subscribe(4)
	defer bus.Unsubscribe(id1)
	defer bus.Unsubscribe(id2)

	// Overflow ch1 intentionally to verify non-blocking delivery.
	for i := 0; i < 5; i++ {
		bus.Publish(Event{
			Type:    EventScanProgress,
			Message: "progress",
		})
	}

	if bus.SubscriberCount() != 2 {
		t.Fatalf("expected 2 subscribers, got %d", bus.SubscriberCount())
	}
	if len(ch2) != 4 {
		t.Fatalf("expected 4 events in ch2, got %d", len(ch2))
	}
	_ = <-ch1
}

func TestWorkerPoolAndRateLimiter(t *testing.T) {
	pool := NewWorkerPool(4, 100.0)
	var counter int64
	for i := 0; i < 16; i++ {
		pool.Submit(func(ctx context.Context) {
			atomic.AddInt64(&counter, 1)
		})
	}
	pool.Stop()
	if atomic.LoadInt64(&counter) != 16 {
		t.Fatalf("expected 16 executed tasks, got %d", counter)
	}
}

func TestAdaptiveThrottlerDowngrade(t *testing.T) {
	bus := NewEventBus()
	defer bus.Close()
	subID, ch := bus.Subscribe(8)
	defer bus.Unsubscribe(subID)

	ac := NewAdaptiveController("adaptive", bus)
	if isOT, _ := ac.IsThrottledToOTSafe("10.10.10.5"); isOT {
		t.Fatalf("expected target to start in balanced IT mode")
	}

	if downgraded := ac.DowngradeToOTSafe("10.10.10.5", "OT port 502 responded"); !downgraded {
		t.Fatalf("expected downgrade to succeed")
	}
	isOT, reason := ac.IsThrottledToOTSafe("10.10.10.5")
	if !isOT || !strings.Contains(reason, "502") {
		t.Fatalf("expected ot-safe throttle active with reason, got isOT=%v reason=%q", isOT, reason)
	}

	// Second downgrade should be idempotent.
	if downgraded := ac.DowngradeToOTSafe("10.10.10.5", "duplicate"); downgraded {
		t.Fatalf("expected second downgrade to return false")
	}

	select {
	case ev := <-ch:
		if ev.Type != EventScanProgress {
			t.Fatalf("expected scan.progress event, got %s", ev.Type)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected throttle event on EventBus")
	}
}

func TestAttackGraphChokePointsAndSimulator(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := storage.Open(filepath.Join(tmpDir, "sim.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	_ = db.AddTarget("10.0.1.10", "ws-corp01", "it")
	_ = db.AddTarget("10.0.1.50", "historian-jump01", "jump,historian,dual-homed")
	_ = db.AddTarget("10.10.10.5", "plc-siemens", "ot")

	_ = db.SaveObservation(storage.Observation{
		TargetIP: "10.0.1.50", Port: 3389, Proto: "tcp", State: "open", Service: "RDP",
	})
	_ = db.SaveObservation(storage.Observation{
		TargetIP: "10.10.10.5", Port: 502, Proto: "tcp", State: "open", Service: "Modbus-TCP",
	})

	ag := NewAttackGraph()
	if err := ag.BuildFromStorage(db); err != nil {
		t.Fatalf("BuildFromStorage failed: %v", err)
	}

	chokes := ag.ListChokePoints()
	if len(chokes) == 0 || chokes[0].ID != "10.0.1.50" {
		t.Fatalf("expected 10.0.1.50 to be flagged as IT-to-OT Choke Point, got: %+v", chokes)
	}

	sim, err := ag.SimulateCompromise("10.0.1.10")
	if err != nil {
		t.Fatalf("SimulateCompromise failed: %v", err)
	}
	if len(sim.CriticalOTAssets) == 0 {
		t.Fatalf("expected 10.10.10.5 to be reachable from 10.0.1.10 via choke point")
	}

	blockRes, err := ag.SimulateBlock(BlockRuleSpec{
		SrcCIDR: "10.0.1.0/24",
		DstCIDR: "10.10.10.0/24",
		Port:    502,
		Proto:   "tcp",
	})
	if err != nil {
		t.Fatalf("SimulateBlock failed: %v", err)
	}
	if blockRes.BaselineReachablePaths == 0 || blockRes.RiskReductionPct <= 0 {
		t.Fatalf("expected positive risk reduction after block simulation, got %+v", blockRes)
	}

	for _, fmtName := range []string{"iptables", "nftables", "cisco"} {
		out, err := ExportFirewallRules([]BlockRuleSpec{blockRes.Rule}, fmtName)
		if err != nil || out == "" {
			t.Fatalf("ExportFirewallRules(%s) failed: %v", fmtName, err)
		}
	}
}

func TestBehavioralDriftBaselineAndDiff(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := storage.Open(filepath.Join(tmpDir, "drift.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	_ = db.AddTarget("10.10.0.5", "plc01", "ot")
	_ = db.SaveObservation(storage.Observation{
		TargetIP:   "10.10.0.5",
		Port:       443,
		Proto:      "tcp",
		State:      "open",
		Service:    "TLS",
		CertSHA256: "aaaa1111",
	})
	_ = db.SaveIdentity(storage.Identity{
		PrimaryIP:  "10.10.0.5",
		MACAddress: "00:11:22:33:44:55",
		Confidence: "HIGH",
	})

	if _, err := SaveBaseline(db, "clean-state"); err != nil {
		t.Fatalf("SaveBaseline failed: %v", err)
	}

	// Introduce rogue host, newly opened port, MAC change, and TLS cert change.
	_ = db.AddTarget("10.10.0.99", "rogue-box", "")
	_ = db.SaveObservation(storage.Observation{
		TargetIP: "10.10.0.5",
		Port:     502,
		Proto:    "tcp",
		State:    "open",
		Service:  "Modbus-TCP",
	})
	_ = db.SaveObservation(storage.Observation{
		TargetIP:   "10.10.0.5",
		Port:       443,
		Proto:      "tcp",
		State:      "open",
		Service:    "TLS",
		CertSHA256: "bbbb2222",
	})
	_ = db.SaveIdentity(storage.Identity{
		PrimaryIP:  "10.10.0.5",
		MACAddress: "aa:bb:cc:dd:ee:ff",
		Confidence: "HIGH",
	})

	bus := NewEventBus()
	defer bus.Close()
	rep, err := DiffBaseline(db, bus, "clean-state")
	if err != nil {
		t.Fatalf("DiffBaseline failed: %v", err)
	}

	if len(rep.RogueHosts) != 1 || rep.RogueHosts[0] != "10.10.0.99" {
		t.Errorf("expected rogue host 10.10.0.99, got %+v", rep.RogueHosts)
	}
	if len(rep.OpenedPorts) != 1 || rep.OpenedPorts[0].Port != 502 {
		t.Errorf("expected opened port 502, got %+v", rep.OpenedPorts)
	}
	if len(rep.MACChanges) != 1 {
		t.Errorf("expected 1 MAC change, got %+v", rep.MACChanges)
	}
	if len(rep.TLSCertChanges) != 1 {
		t.Errorf("expected 1 TLS cert change, got %+v", rep.TLSCertChanges)
	}
}

func TestEmbeddedYAMLRulesEngine(t *testing.T) {
	re, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatalf("LoadEmbeddedRules failed: %v", err)
	}
	if len(re.Rules()) < 6 {
		t.Fatalf("expected starter YAML rules in it/net/ot, got %d", len(re.Rules()))
	}

	hits := re.Match(502, "tcp", "Modbus-TCP", "Vendor: Schneider | Modicon")
	if len(hits) == 0 || !hits[0].IsOT {
		t.Fatalf("expected OT Modbus rule match, got %+v", hits)
	}
	if !re.IsOTPort(4840) {
		t.Fatalf("expected port 4840 to be classified as OT by YAML rules")
	}
}

func TestIdentityFusionAndDrift(t *testing.T) {
	bus := NewEventBus()
	defer bus.Close()
	fe := NewFusionEngine(nil)
	fe.SetEventBus(bus)

	fe.Ingest(TelemetrySignal{
		IP:          "10.0.0.15",
		Hostname:    "hmi-station.plant.local",
		SourceProto: "dns",
	})

	ident, drift := fe.Ingest(TelemetrySignal{
		IP:          "10.0.0.15",
		NetBIOSName: "HMI-STATION",
		Domain:      "PLANT",
		OSInfo:      "Windows 10 Pro",
		MACAddress:  "00:50:56:AB:CD:EF",
		SourceProto: "smb",
	})
	if drift != nil {
		t.Errorf("unexpected drift on initial correlation: %+v", drift)
	}
	if ident.Confidence != "AUTHORITATIVE" && ident.Confidence != "HIGH" {
		t.Errorf("expected high/authoritative confidence, got %s", ident.Confidence)
	}

	_, drift = fe.Ingest(TelemetrySignal{
		IP:          "10.0.0.88",
		MACAddress:  "00:50:56:AB:CD:EF",
		SourceProto: "arp",
	})
	if drift == nil || drift.IP != "10.0.0.88" {
		t.Fatalf("expected drift event on 10.0.0.88, got %+v", drift)
	}
	_ = os.RemoveAll("")
}
