package engine

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/falcon-toolkit/falcon/internal/storage"
)

// TelemetrySignal carries individual identity indicators from protocol probes.
type TelemetrySignal struct {
	IP          string    `json:"ip"`
	MACAddress  string    `json:"mac_address,omitempty"`
	Hostname    string    `json:"hostname,omitempty"`
	NetBIOSName string    `json:"netbios_name,omitempty"`
	Domain      string    `json:"domain,omitempty"`
	OSInfo      string    `json:"os_info,omitempty"`
	SourceProto string    `json:"source_proto"` // "smb", "tls", "snmp", "dns", "ics", "arp"
	ObservedAt  time.Time `json:"observed_at"`
}

// FusionEngine manages multi-source identity correlation and drift tracking.
type FusionEngine struct {
	mu         sync.RWMutex
	db         *storage.DB
	bus        *EventBus
	identities map[string]*storage.Identity
	macToIP    map[string]string
	hostToIP   map[string]string
}

// NewFusionEngine creates an Identity Fusion engine.
func NewFusionEngine(db *storage.DB) *FusionEngine {
	fe := &FusionEngine{
		db:         db,
		identities: make(map[string]*storage.Identity),
		macToIP:    make(map[string]string),
		hostToIP:   make(map[string]string),
	}

	if db != nil {
		fe.Reload(db)
	}

	return fe
}

// SetEventBus attaches an EventBus for publishing drift.detected events.
func (fe *FusionEngine) SetEventBus(bus *EventBus) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.bus = bus
}

// Reload refreshes the fusion cache from a SQLite database (used on workspace switch).
func (fe *FusionEngine) Reload(db *storage.DB) {
	fe.mu.Lock()
	defer fe.mu.Unlock()

	fe.db = db
	fe.identities = make(map[string]*storage.Identity)
	fe.macToIP = make(map[string]string)
	fe.hostToIP = make(map[string]string)

	if db == nil {
		return
	}
	if list, err := db.ListIdentities(); err == nil {
		for i := range list {
			item := list[i]
			fe.identities[item.PrimaryIP] = &item
			if item.MACAddress != "" {
				fe.macToIP[strings.ToLower(item.MACAddress)] = item.PrimaryIP
			}
			if item.Hostname != "" {
				fe.hostToIP[strings.ToLower(item.Hostname)] = item.PrimaryIP
			}
		}
	}
}

// Ingest merges a telemetry signal into the authoritative identity records.
func (fe *FusionEngine) Ingest(sig TelemetrySignal) (*storage.Identity, *storage.IdentityDrift) {
	fe.mu.Lock()
	bus := fe.bus

	ip := strings.TrimSpace(sig.IP)
	if ip == "" {
		fe.mu.Unlock()
		return nil, nil
	}

	if sig.ObservedAt.IsZero() {
		sig.ObservedAt = time.Now().UTC()
	}

	var drift *storage.IdentityDrift

	// 1. Check for IP drift via MAC address
	if sig.MACAddress != "" {
		macKey := strings.ToLower(sig.MACAddress)
		if prevIP, ok := fe.macToIP[macKey]; ok && prevIP != ip {
			drift = &storage.IdentityDrift{
				IdentityID:  fmt.Sprintf("id-%s", strings.ReplaceAll(ip, ".", "-")),
				IP:          ip,
				Description: fmt.Sprintf("MAC Address %s drifted from %s to %s", sig.MACAddress, prevIP, ip),
				DetectedAt:  sig.ObservedAt,
			}
		}
		fe.macToIP[macKey] = ip
	}

	// 2. Check for IP drift via Hostname / NetBIOS
	host := sig.Hostname
	if host == "" {
		host = sig.NetBIOSName
	}
	if host != "" {
		hostKey := strings.ToLower(host)
		if prevIP, ok := fe.hostToIP[hostKey]; ok && prevIP != ip && drift == nil {
			drift = &storage.IdentityDrift{
				IdentityID:  fmt.Sprintf("id-%s", strings.ReplaceAll(ip, ".", "-")),
				IP:          ip,
				Description: fmt.Sprintf("Hostname %s drifted from %s to %s", host, prevIP, ip),
				DetectedAt:  sig.ObservedAt,
			}
		}
		fe.hostToIP[hostKey] = ip
	}

	// 3. Retrieve or instantiate Identity
	ident, exists := fe.identities[ip]
	if !exists {
		ident = &storage.Identity{
			ID:         fmt.Sprintf("id-%s", strings.ReplaceAll(ip, ".", "-")),
			PrimaryIP:  ip,
			Confidence: "LOW",
			UpdatedAt:  sig.ObservedAt,
		}
		fe.identities[ip] = ident
	}

	// 4. Correlate fields
	if sig.MACAddress != "" {
		ident.MACAddress = sig.MACAddress
	}
	if sig.Hostname != "" {
		ident.Hostname = sig.Hostname
	}
	if sig.NetBIOSName != "" {
		ident.NetBIOSName = sig.NetBIOSName
	}
	if sig.Domain != "" {
		ident.Domain = sig.Domain
	}
	if sig.OSInfo != "" {
		ident.OSInfo = sig.OSInfo
	}
	ident.UpdatedAt = sig.ObservedAt
	ident.Confidence = calculateConfidence(ident)

	if fe.db != nil {
		_ = fe.db.SaveIdentity(*ident)
		if drift != nil {
			_ = fe.db.SaveIdentityDrift(*drift)
		}
	}
	identCopy := *ident
	fe.mu.Unlock()

	if drift != nil && bus != nil {
		bus.Publish(Event{
			Type:    EventDriftDetected,
			Target:  ip,
			Message: drift.Description,
			Data: map[string]interface{}{
				"identity_id": drift.IdentityID,
				"source":      sig.SourceProto,
			},
		})
	}

	return &identCopy, drift
}

func calculateConfidence(ident *storage.Identity) string {
	score := 0
	if ident.PrimaryIP != "" {
		score++
	}
	if ident.Hostname != "" {
		score += 2
	}
	if ident.NetBIOSName != "" {
		score += 3
	}
	if ident.Domain != "" {
		score += 2
	}
	if ident.MACAddress != "" {
		score += 3
	}
	if ident.OSInfo != "" {
		score += 2
	}

	if score >= 7 {
		return "AUTHORITATIVE"
	} else if score >= 4 {
		return "HIGH"
	} else if score >= 2 {
		return "MEDIUM"
	}
	return "LOW"
}

// Get retrieves fused identity by IP.
func (fe *FusionEngine) Get(ip string) (*storage.Identity, bool) {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	ident, ok := fe.identities[ip]
	if !ok {
		return nil, false
	}
	cp := *ident
	return &cp, true
}

// All returns all fused identity records.
func (fe *FusionEngine) All() []storage.Identity {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	list := make([]storage.Identity, 0, len(fe.identities))
	for _, idn := range fe.identities {
		list = append(list, *idn)
	}
	return list
}
