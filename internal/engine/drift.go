package engine

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/falcon-toolkit/falcon/internal/storage"
)

// BaselineSnapshot captures a point-in-time inventory of hosts, ports, MACs, and TLS certs.
type BaselineSnapshot struct {
	Name         string                `json:"name"`
	CreatedAt    time.Time             `json:"created_at"`
	Targets      []storage.Target      `json:"targets"`
	Observations []storage.Observation `json:"observations"`
	Identities   []storage.Identity    `json:"identities"`
}

// PortChange records a newly opened or closed port relative to a baseline.
type PortChange struct {
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Service string `json:"service"`
	Change  string `json:"change"` // "opened" or "closed"
}

// MACChange records a MAC address alteration for a host IP.
type MACChange struct {
	IP     string `json:"ip"`
	OldMAC string `json:"old_mac"`
	NewMAC string `json:"new_mac"`
}

// TLSCertChange records a TLS SHA-256 certificate change on an IP:Port.
type TLSCertChange struct {
	IP         string `json:"ip"`
	Port       int    `json:"port"`
	OldSHA256  string `json:"old_sha256"`
	NewSHA256  string `json:"new_sha256"`
}

// DriftReport summarizes all behavioral anomalies detected against a saved baseline.
type DriftReport struct {
	BaselineName   string          `json:"baseline_name"`
	BaselineTime   time.Time       `json:"baseline_time"`
	ComparedAt     time.Time       `json:"compared_at"`
	RogueHosts     []string        `json:"rogue_hosts"`
	MissingHosts   []string        `json:"missing_hosts"`
	OpenedPorts    []PortChange    `json:"opened_ports"`
	ClosedPorts    []PortChange    `json:"closed_ports"`
	MACChanges     []MACChange     `json:"mac_changes"`
	TLSCertChanges []TLSCertChange `json:"tls_cert_changes"`
	TotalDrifts    int             `json:"total_drifts"`
}

// SaveBaseline serializes current SQLite state into a named baseline snapshot.
func SaveBaseline(db *storage.DB, name string) (*BaselineSnapshot, error) {
	if db == nil {
		return nil, fmt.Errorf("database handle is nil")
	}
	targets, err := db.ListTargets()
	if err != nil {
		return nil, err
	}
	obs, err := db.ListObservations()
	if err != nil {
		return nil, err
	}
	idents, err := db.ListIdentities()
	if err != nil {
		return nil, err
	}

	snap := &BaselineSnapshot{
		Name:         strings.TrimSpace(name),
		CreatedAt:    time.Now().UTC(),
		Targets:      targets,
		Observations: obs,
		Identities:   idents,
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("serializing baseline snapshot: %w", err)
	}
	if _, err := db.SaveBaseline(snap.Name, string(raw)); err != nil {
		return nil, err
	}
	return snap, nil
}

// DiffBaseline compares current live database state against a previously saved baseline.
func DiffBaseline(db *storage.DB, bus *EventBus, baselineName string) (*DriftReport, error) {
	if db == nil {
		return nil, fmt.Errorf("database handle is nil")
	}

	rec, err := db.GetBaseline(baselineName)
	if err != nil {
		return nil, fmt.Errorf("loading baseline %q: %w", baselineName, err)
	}

	var base BaselineSnapshot
	if err := json.Unmarshal([]byte(rec.SnapshotJSON), &base); err != nil {
		return nil, fmt.Errorf("decoding baseline %q: %w", baselineName, err)
	}

	currTargets, err := db.ListTargets()
	if err != nil {
		return nil, err
	}
	currObs, err := db.ListObservations()
	if err != nil {
		return nil, err
	}
	currIdents, err := db.ListIdentities()
	if err != nil {
		return nil, err
	}

	report := &DriftReport{
		BaselineName: rec.Name,
		BaselineTime: rec.CreatedAt,
		ComparedAt:   time.Now().UTC(),
	}

	// 1. Rogue & Missing Hosts
	baseHosts := make(map[string]bool)
	for _, t := range base.Targets {
		baseHosts[t.IP] = true
	}
	currHosts := make(map[string]bool)
	for _, t := range currTargets {
		currHosts[t.IP] = true
		if !baseHosts[t.IP] {
			report.RogueHosts = append(report.RogueHosts, t.IP)
		}
	}
	for ip := range baseHosts {
		if !currHosts[ip] {
			report.MissingHosts = append(report.MissingHosts, ip)
		}
	}
	sort.Strings(report.RogueHosts)
	sort.Strings(report.MissingHosts)

	// 2. Opened & Closed Ports + TLS Certificate Changes
	type portKey struct {
		ip    string
		port  int
		proto string
	}
	basePortMap := make(map[portKey]storage.Observation)
	for _, o := range base.Observations {
		if o.State == "open" {
			basePortMap[portKey{o.TargetIP, o.Port, strings.ToLower(o.Proto)}] = o
		}
	}
	currPortMap := make(map[portKey]storage.Observation)
	for _, o := range currObs {
		if o.State != "open" {
			continue
		}
		k := portKey{o.TargetIP, o.Port, strings.ToLower(o.Proto)}
		currPortMap[k] = o
		prev, existed := basePortMap[k]
		if !existed {
			report.OpenedPorts = append(report.OpenedPorts, PortChange{
				IP:      o.TargetIP,
				Port:    o.Port,
				Proto:   o.Proto,
				Service: o.Service,
				Change:  "opened",
			})
		} else if prev.CertSHA256 != "" && o.CertSHA256 != "" && !strings.EqualFold(prev.CertSHA256, o.CertSHA256) {
			report.TLSCertChanges = append(report.TLSCertChanges, TLSCertChange{
				IP:        o.TargetIP,
				Port:      o.Port,
				OldSHA256: prev.CertSHA256,
				NewSHA256: o.CertSHA256,
			})
		}
	}
	for k, prev := range basePortMap {
		if _, exists := currPortMap[k]; !exists {
			report.ClosedPorts = append(report.ClosedPorts, PortChange{
				IP:      prev.TargetIP,
				Port:    prev.Port,
				Proto:   prev.Proto,
				Service: prev.Service,
				Change:  "closed",
			})
		}
	}

	// 3. MAC Address Changes
	baseMAC := make(map[string]string)
	for _, id := range base.Identities {
		if id.MACAddress != "" {
			baseMAC[id.PrimaryIP] = strings.ToLower(id.MACAddress)
		}
	}
	for _, id := range currIdents {
		if id.MACAddress == "" {
			continue
		}
		if old, ok := baseMAC[id.PrimaryIP]; ok && old != strings.ToLower(id.MACAddress) {
			report.MACChanges = append(report.MACChanges, MACChange{
				IP:     id.PrimaryIP,
				OldMAC: old,
				NewMAC: strings.ToLower(id.MACAddress),
			})
		}
	}

	report.TotalDrifts = len(report.RogueHosts) + len(report.MissingHosts) +
		len(report.OpenedPorts) + len(report.ClosedPorts) +
		len(report.MACChanges) + len(report.TLSCertChanges)

	if bus != nil && report.TotalDrifts > 0 {
		for _, ip := range report.RogueHosts {
			bus.Publish(Event{
				Type:    EventDriftDetected,
				Target:  ip,
				Message: fmt.Sprintf("Rogue host detected vs baseline %q: %s", baselineName, ip),
			})
		}
		for _, pc := range report.OpenedPorts {
			bus.Publish(Event{
				Type:    EventDriftDetected,
				Target:  pc.IP,
				Message: fmt.Sprintf("Newly opened port vs baseline %q: %s:%d/%s (%s)", baselineName, pc.IP, pc.Port, pc.Proto, pc.Service),
			})
		}
		for _, mc := range report.MACChanges {
			bus.Publish(Event{
				Type:    EventDriftDetected,
				Target:  mc.IP,
				Message: fmt.Sprintf("MAC address changed on %s: %s -> %s", mc.IP, mc.OldMAC, mc.NewMAC),
			})
		}
		for _, tc := range report.TLSCertChanges {
			bus.Publish(Event{
				Type:    EventDriftDetected,
				Target:  tc.IP,
				Message: fmt.Sprintf("TLS certificate SHA-256 changed on %s:%d", tc.IP, tc.Port),
			})
		}
	}

	return report, nil
}
