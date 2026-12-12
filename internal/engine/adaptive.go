package engine

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/falcon-toolkit/falcon/internal/protocols"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

// PortSpec defines a port and service probed during standard IT + OT audits.
type PortSpec struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Name  string `json:"name"`
	IsOT  bool   `json:"is_ot"`
}

// StandardAuditPorts lists all IT, Core Net, and OT/ICS ports evaluated by Falcon v4.0.0.
var StandardAuditPorts = []PortSpec{
	// OT / ICS
	{Port: 502, Proto: "tcp", Name: "Modbus-TCP", IsOT: true},
	{Port: 102, Proto: "tcp", Name: "Siemens-S7", IsOT: true},
	{Port: 47808, Proto: "udp", Name: "BACnet/IP", IsOT: true},
	{Port: 44818, Proto: "tcp", Name: "EtherNet/IP", IsOT: true},
	{Port: 4840, Proto: "tcp", Name: "OPC-UA", IsOT: true},
	{Port: 20000, Proto: "tcp", Name: "DNP3", IsOT: true},
	{Port: 2404, Proto: "tcp", Name: "IEC-104", IsOT: true},
	{Port: 1883, Proto: "tcp", Name: "MQTT", IsOT: true},
	{Port: 8883, Proto: "tcp", Name: "MQTT-TLS", IsOT: true},
	// Core Net & IT Infrastructure
	{Port: 53, Proto: "udp", Name: "DNS", IsOT: false},
	{Port: 161, Proto: "udp", Name: "SNMP", IsOT: false},
	{Port: 22, Proto: "tcp", Name: "SSH", IsOT: false},
	{Port: 80, Proto: "tcp", Name: "HTTP", IsOT: false},
	{Port: 443, Proto: "tcp", Name: "HTTPS/TLS", IsOT: false},
	{Port: 389, Proto: "tcp", Name: "LDAP", IsOT: false},
	{Port: 636, Proto: "tcp", Name: "LDAPS", IsOT: false},
	{Port: 445, Proto: "tcp", Name: "SMB", IsOT: false},
	{Port: 1433, Proto: "tcp", Name: "MSSQL", IsOT: false},
	{Port: 3389, Proto: "tcp", Name: "RDP", IsOT: false},
	{Port: 5432, Proto: "tcp", Name: "PostgreSQL", IsOT: false},
	{Port: 5985, Proto: "tcp", Name: "WinRM", IsOT: false},
	{Port: 5986, Proto: "tcp", Name: "WinRM-HTTPS", IsOT: false},
	{Port: 6379, Proto: "tcp", Name: "Redis", IsOT: false},
	{Port: 2375, Proto: "tcp", Name: "Docker-API", IsOT: false},
	{Port: 6443, Proto: "tcp", Name: "Kubernetes-API", IsOT: false},
	{Port: 8080, Proto: "tcp", Name: "HTTP-Alt", IsOT: false},
	{Port: 8443, Proto: "tcp", Name: "HTTPS-Alt", IsOT: false},
}

// TargetThrottleState tracks per-target adaptive pacing.
type TargetThrottleState struct {
	mu          sync.Mutex
	isOT        bool
	reason      string
	limiter     *RateLimiter
	concurrency chan struct{}
	timeout     time.Duration
}

// AdaptiveController manages per-target automatic throttling from balanced -> ot-safe.
type AdaptiveController struct {
	mu      sync.RWMutex
	mode    string
	targets map[string]*TargetThrottleState
	bus     *EventBus
}

// NewAdaptiveController constructs an AdaptiveController for a profile ("adaptive", "ot-safe", "balanced", "fast").
func NewAdaptiveController(profileName string, bus *EventBus) *AdaptiveController {
	if profileName == "" {
		profileName = "adaptive"
	}
	return &AdaptiveController{
		mode:    profileName,
		targets: make(map[string]*TargetThrottleState),
		bus:     bus,
	}
}

func (ac *AdaptiveController) getState(target string) *TargetThrottleState {
	ac.mu.RLock()
	st, ok := ac.targets[target]
	ac.mu.RUnlock()
	if ok {
		return st
	}

	ac.mu.Lock()
	defer ac.mu.Unlock()
	if st, ok = ac.targets[target]; ok {
		return st
	}

	prof := GetProfile(ac.mode)
	st = &TargetThrottleState{
		isOT:        prof.Name == "ot-safe",
		limiter:     NewRateLimiter(prof.Rate, prof.Workers),
		concurrency: make(chan struct{}, prof.Workers),
		timeout:     prof.Timeout,
	}
	ac.targets[target] = st
	return st
}

// DowngradeToOTSafe throttles a specific target down to ot-safe (4 workers, 10 req/s, 5s timeout).
func (ac *AdaptiveController) DowngradeToOTSafe(target, reason string) bool {
	if ac.mode != "adaptive" && ac.mode != "" {
		return false
	}
	st := ac.getState(target)
	st.mu.Lock()
	if st.isOT {
		st.mu.Unlock()
		return false
	}
	st.isOT = true
	st.reason = reason
	st.limiter = NewRateLimiter(ProfileOTSafe.Rate, ProfileOTSafe.Workers)
	st.concurrency = make(chan struct{}, ProfileOTSafe.Workers)
	st.timeout = ProfileOTSafe.Timeout
	st.mu.Unlock()

	if ac.bus != nil {
		ac.bus.Publish(Event{
			Type:    EventScanProgress,
			Target:  target,
			Message: fmt.Sprintf("Adaptive throttle engaged: downgraded %s to ot-safe (%s)", target, reason),
			Data: map[string]interface{}{
				"profile": "ot-safe",
				"reason":  reason,
			},
		})
	}
	return true
}

// IsThrottledToOTSafe reports whether a target is currently paced at ot-safe limits.
func (ac *AdaptiveController) IsThrottledToOTSafe(target string) (bool, string) {
	ac.mu.RLock()
	st, ok := ac.targets[target]
	ac.mu.RUnlock()
	if !ok {
		return ac.mode == "ot-safe", ""
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.isOT, st.reason
}

// Acquire respects the target's active token-bucket rate limiter and concurrency slot.
func (ac *AdaptiveController) Acquire(ctx context.Context, target string) (time.Duration, func(), error) {
	st := ac.getState(target)
	st.mu.Lock()
	limiter := st.limiter
	sem := st.concurrency
	timeout := st.timeout
	st.mu.Unlock()

	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case sem <- struct{}{}:
	}

	if err := limiter.Wait(ctx); err != nil {
		<-sem
		return 0, nil, err
	}

	return timeout, func() { <-sem }, nil
}

// AuditOptions configures a decoupled engine assessment run.
type AuditOptions struct {
	Workspace    string
	Profile      string
	Workers      int
	Rate         float64
	DryRun       bool
	FilterTarget string
	Ports        []PortSpec
}

// DryRunReport holds structured zero-socket scope & pacing verification results.
type DryRunReport struct {
	InScopeTargets  []string `json:"in_scope_targets"`
	DroppedTargets  []string `json:"dropped_targets"`
	ProfileName     string   `json:"profile_name"`
	Workers         int      `json:"workers"`
	Rate            float64  `json:"rate"`
	Protocols       []string `json:"protocols"`
	TotalProbesPlan int      `json:"total_probes_planned"`
}

// AuditFinding summarizes an identified service and matched YAML rules.
type AuditFinding struct {
	TargetIP   string      `json:"target_ip"`
	Port       int         `json:"port"`
	Proto      string      `json:"proto"`
	Service    string      `json:"service"`
	Banner     string      `json:"banner"`
	CertSHA256 string      `json:"cert_sha256,omitempty"`
	RuleHits   []RuleMatch `json:"rule_hits,omitempty"`
}

// AuditSummary summarizes a completed scan without writing anything to stdout/stderr.
type AuditSummary struct {
	Workspace         string         `json:"workspace"`
	Profile           string         `json:"profile"`
	TargetsScanned    int            `json:"targets_scanned"`
	TargetsSkipped    int            `json:"targets_skipped"`
	FindingsCount     int            `json:"findings_count"`
	ThrottledOTHosts  []string       `json:"throttled_ot_hosts"`
	Findings          []AuditFinding `json:"findings"`
	DurationMs        int64          `json:"duration_ms"`
}

// AssessmentEngine orchestrates pure-Go discovery, protocol probing, YAML rule matching, and EventBus updates.
type AssessmentEngine struct {
	db     *storage.DB
	guard  *ScopeGuard
	graph  *AttackGraph
	fusion *FusionEngine
	rules  *RuleEngine
	bus    *EventBus
}

// NewAssessmentEngine creates a decoupled assessment orchestrator.
func NewAssessmentEngine(db *storage.DB, guard *ScopeGuard, graph *AttackGraph, fusion *FusionEngine, rules *RuleEngine, bus *EventBus) *AssessmentEngine {
	return &AssessmentEngine{
		db:     db,
		guard:  guard,
		graph:  graph,
		fusion: fusion,
		rules:  rules,
		bus:    bus,
	}
}

// PlanDryRun validates scope rules without opening sockets or dispatching packets.
func (ae *AssessmentEngine) PlanDryRun(opts AuditOptions) (*DryRunReport, error) {
	prof := GetProfile(opts.Profile)
	workers := prof.Workers
	if opts.Workers > 0 {
		workers = opts.Workers
	}
	rate := prof.Rate
	if opts.Rate > 0 {
		rate = opts.Rate
	}

	targets, err := ae.resolveTargets(opts.FilterTarget)
	if err != nil {
		return nil, err
	}

	ports := opts.Ports
	if len(ports) == 0 {
		ports = StandardAuditPorts
	}

	rep := &DryRunReport{
		ProfileName: prof.Name,
		Workers:     workers,
		Rate:        rate,
		Protocols: []string{
			"Modbus-TCP", "Siemens-S7", "BACnet/IP", "EtherNet/IP",
			"OPC-UA", "DNP3", "IEC-104", "MQTT",
			"SMB2/NTLM", "LDAP", "RDP", "WinRM", "MSSQL", "PostgreSQL", "Redis", "Docker", "Kubernetes",
			"DNS", "SNMP", "TLS", "SSH", "HTTP/S",
		},
	}

	for _, t := range targets {
		if err := ae.guard.CheckAllowed(t.IP); err == nil {
			rep.InScopeTargets = append(rep.InScopeTargets, t.IP)
		} else {
			rep.DroppedTargets = append(rep.DroppedTargets, t.IP)
		}
	}
	rep.TotalProbesPlan = len(rep.InScopeTargets) * len(ports)
	return rep, nil
}

// RunAudit executes a scope-guarded, adaptive IT+OT audit and returns structured results.
func (ae *AssessmentEngine) RunAudit(ctx context.Context, opts AuditOptions) (*AuditSummary, error) {
	start := time.Now()
	prof := GetProfile(opts.Profile)
	workers := prof.Workers
	if opts.Workers > 0 {
		workers = opts.Workers
	}
	rate := prof.Rate
	if opts.Rate > 0 {
		rate = opts.Rate
	}

	targets, err := ae.resolveTargets(opts.FilterTarget)
	if err != nil {
		return nil, err
	}

	ports := opts.Ports
	if len(ports) == 0 {
		ports = StandardAuditPorts
	}

	adaptive := NewAdaptiveController(prof.Name, ae.bus)
	pool := NewWorkerPool(workers, rate)
	defer pool.Stop()

	var mu sync.Mutex
	var findings []AuditFinding
	throttledMap := make(map[string]bool)
	scannedTargets := 0
	skippedTargets := 0

	totalTasks := 0
	for _, t := range targets {
		if err := ae.guard.CheckAllowed(t.IP); err != nil {
			skippedTargets++
			continue
		}
		scannedTargets++
		if ae.bus != nil {
			ae.bus.Publish(Event{
				Type:      EventTargetDiscovered,
				Workspace: opts.Workspace,
				Target:    t.IP,
				Message:   fmt.Sprintf("Target queued for %s assessment: %s", prof.Name, t.IP),
			})
		}

		targetIP := t.IP
		for _, p := range ports {
			portDef := p
			totalTasks++
			pool.Submit(func(taskCtx context.Context) {
				mergedCtx := ctx
				if mergedCtx == nil {
					mergedCtx = taskCtx
				}
				timeout, release, aerr := adaptive.Acquire(mergedCtx, targetIP)
				if aerr != nil {
					return
				}
				defer release()

				probeCtx, cancel := context.WithTimeout(mergedCtx, timeout)
				defer cancel()

				finding := ae.ProbeSingle(probeCtx, targetIP, portDef.Port, portDef.Proto, portDef.Name, timeout)
				if finding == nil {
					return
				}

				isOT := portDef.IsOT || isOTService(finding.Service, finding.Port)
				if ae.rules != nil {
					finding.RuleHits = ae.rules.Match(finding.Port, finding.Proto, finding.Service, finding.Banner)
					for _, hit := range finding.RuleHits {
						if hit.IsOT {
							isOT = true
						}
					}
				}

				if isOT {
					adaptive.DowngradeToOTSafe(targetIP, fmt.Sprintf("OT service %s on port %d", finding.Service, finding.Port))
					mu.Lock()
					throttledMap[targetIP] = true
					mu.Unlock()
				}

				mu.Lock()
				findings = append(findings, *finding)
				mu.Unlock()

				if ae.bus != nil {
					ae.bus.Publish(Event{
						Type:      EventServiceIdentified,
						Workspace: opts.Workspace,
						Target:    targetIP,
						Message:   fmt.Sprintf("%s:%d [%s] %s", targetIP, finding.Port, finding.Service, finding.Banner),
						Data: map[string]interface{}{
							"port":    finding.Port,
							"proto":   finding.Proto,
							"service": finding.Service,
							"is_ot":   isOT,
						},
					})
				}
			})
		}
	}

	pool.Stop()

	for _, t := range targets {
		if ae.guard.IsAllowed(t.IP) && ae.db != nil {
			_ = ae.db.UpdateTargetStatus(t.IP, "scanned")
		}
	}

	if ae.graph != nil && ae.db != nil {
		_ = ae.graph.BuildFromStorage(ae.db)
	}

	var throttled []string
	for ip := range throttledMap {
		throttled = append(throttled, ip)
	}

	if ae.bus != nil {
		ae.bus.Publish(Event{
			Type:      EventScanProgress,
			Workspace: opts.Workspace,
			Message:   fmt.Sprintf("Audit completed: %d targets, %d findings", scannedTargets, len(findings)),
			Data: map[string]interface{}{
				"completed_probes": totalTasks,
				"findings":         len(findings),
			},
		})
	}

	return &AuditSummary{
		Workspace:        opts.Workspace,
		Profile:          prof.Name,
		TargetsScanned:   scannedTargets,
		TargetsSkipped:   skippedTargets,
		FindingsCount:    len(findings),
		ThrottledOTHosts: throttled,
		Findings:         findings,
		DurationMs:       time.Since(start).Milliseconds(),
	}, nil
}

// ProbeSingle performs one scope-guarded protocol handshake and persists observation/identity telemetry.
func (ae *AssessmentEngine) ProbeSingle(ctx context.Context, host string, port int, proto, expectedService string, timeout time.Duration) *AuditFinding {
	if err := ae.guard.CheckAllowed(host); err != nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	saveObs := func(service, banner, p, certSHA string) *AuditFinding {
		obs := storage.Observation{
			TargetIP:   host,
			Port:       port,
			Proto:      p,
			State:      "open",
			Service:    service,
			Banner:     banner,
			CertSHA256: certSHA,
		}
		if ae.db != nil {
			_ = ae.db.SaveObservation(obs)
		}
		return &AuditFinding{
			TargetIP:   host,
			Port:       port,
			Proto:      p,
			Service:    service,
			Banner:     banner,
			CertSHA256: certSHA,
		}
	}

	switch port {
	case 502:
		if prof, err := protocols.ProbeModbus(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "modbus"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 102:
		if prof, err := protocols.ProbeS7(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "s7"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 47808:
		if prof, err := protocols.ProbeBACnet(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "bacnet"})
			return saveObs(prof.Protocol, prof.Details, "udp", "")
		}
	case 44818:
		if prof, err := protocols.ProbeENIP(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "enip"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 4840:
		if prof, err := protocols.ProbeOPCUA(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "opc-ua"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 20000:
		if prof, err := protocols.ProbeDNP3(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "dnp3"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 2404:
		if prof, err := protocols.ProbeIEC104(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "iec-104"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 1883, 8883:
		if prof, err := protocols.ProbeMQTT(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.Details, SourceProto: "mqtt"})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 445:
		if prof, err := protocols.ProbeSMB(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{
				IP:          host,
				Hostname:    prof.DNSComputerName,
				NetBIOSName: prof.NetBIOSComputerName,
				Domain:      prof.NetBIOSDomainName,
				OSInfo:      prof.OSVersion,
				SourceProto: "smb",
			})
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 161:
		if prof, err := protocols.ProbeSNMP(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, OSInfo: prof.SysDescr, SourceProto: "snmp"})
			return saveObs(prof.Protocol, prof.Details, "udp", "")
		}
	case 53:
		if prof, err := protocols.AuditDNS(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs("DNS", prof.Details, "udp", "")
		}
	case 22:
		if prof, err := protocols.ProbeSSH(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Banner, "tcp", "")
		}
	case 80, 8080:
		if prof, err := protocols.ProbeHTTP(ctx, host, port, false, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 443, 8443:
		if prof, err := protocols.ProbeTLS(ctx, host, port, timeout); err == nil && prof != nil {
			ae.ingestSignal(TelemetrySignal{IP: host, Hostname: prof.CommonName, SourceProto: "tls"})
			return saveObs(prof.Protocol, prof.Details, "tcp", prof.CertSHA256)
		}
	case 389, 636:
		if prof, err := protocols.ProbeLDAP(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 3389:
		if prof, err := protocols.ProbeRDP(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 5985, 5986:
		if prof, err := protocols.ProbeWinRM(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 1433:
		if prof, err := protocols.ProbeMSSQL(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 5432:
		if prof, err := protocols.ProbePostgres(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 6379:
		if prof, err := protocols.ProbeRedis(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 2375, 2376:
		if prof, err := protocols.ProbeDocker(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	case 6443, 10250:
		if prof, err := protocols.ProbeKubernetes(ctx, host, port, timeout); err == nil && prof != nil {
			return saveObs(prof.Protocol, prof.Details, "tcp", "")
		}
	default:
		if proto == "" {
			proto = "tcp"
		}
		if proto == "tcp" {
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
			if err == nil {
				_ = conn.Close()
				return saveObs(expectedService, "Open TCP listener", "tcp", "")
			}
		}
	}
	return nil
}

func (ae *AssessmentEngine) ingestSignal(sig TelemetrySignal) {
	if ae.fusion != nil {
		ae.fusion.Ingest(sig)
	}
}

func (ae *AssessmentEngine) resolveTargets(filterTarget string) ([]storage.Target, error) {
	if filterTarget != "" {
		return []storage.Target{{IP: filterTarget, Status: "pending"}}, nil
	}
	if ae.db == nil {
		return nil, fmt.Errorf("database handle is nil")
	}
	targets, err := ae.db.ListTargets()
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets registered. Add targets with 'target add <ip>' before running audit")
	}
	return targets, nil
}
