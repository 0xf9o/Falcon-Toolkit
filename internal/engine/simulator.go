package engine

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// CompromiseSimulation describes the blast radius starting from a compromised host node.
type CompromiseSimulation struct {
	CompromisedIP      string              `json:"compromised_ip"`
	ReachableAssets    []string            `json:"reachable_assets"`
	CriticalOTAssets   []string            `json:"critical_ot_assets"`
	ChokePointsCrossed []string            `json:"choke_points_crossed,omitempty"`
	ShortestPaths      []*AttackPathResult `json:"shortest_paths"`
	BlastRadiusPct     float64             `json:"blast_radius_pct"`
}

// BlockRuleSpec defines a containment firewall filter for What-If simulation and rule export.
type BlockRuleSpec struct {
	SrcCIDR string `json:"src_cidr"`
	DstCIDR string `json:"dst_cidr"`
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
}

// BlockSimulationResult measures attack surface reduction after applying a containment rule.
type BlockSimulationResult struct {
	Rule                     BlockRuleSpec `json:"rule"`
	BaselineReachablePaths   int           `json:"baseline_reachable_paths"`
	RemainingReachablePaths  int           `json:"remaining_reachable_paths"`
	BlockedPathsCount        int           `json:"blocked_paths_count"`
	RiskReductionPct         float64       `json:"risk_reduction_pct"`
}

// SimulateCompromise calculates all reachable assets and shortest attack paths from compromisedIP.
func (ag *AttackGraph) SimulateCompromise(compromisedIP string) (*CompromiseSimulation, error) {
	ag.mu.RLock()
	if _, ok := ag.nodes[compromisedIP]; !ok {
		ag.mu.RUnlock()
		return nil, fmt.Errorf("node %q not found in attack graph", compromisedIP)
	}

	var allHosts []string
	var criticalTargets []string
	nodeSnapshot := make(map[string]*GraphNode, len(ag.nodes))
	for id, n := range ag.nodes {
		nodeSnapshot[id] = n
		if n.NodeType == "host" && id != compromisedIP {
			allHosts = append(allHosts, id)
			if n.Zone == "ot" || n.Zone == "pivot" {
				criticalTargets = append(criticalTargets, id)
			}
		}
		if n.NodeType == "service" && n.Zone == "ot" {
			criticalTargets = append(criticalTargets, id)
		}
	}
	ag.mu.RUnlock()

	sort.Strings(allHosts)
	sort.Strings(criticalTargets)

	// BFS/Dijkstra across all hosts & critical OT nodes
	reachableSet := make(map[string]bool)
	chokeSet := make(map[string]bool)
	var paths []*AttackPathResult

	// Inspect reachability to every host & critical OT service
	candidates := append([]string{}, allHosts...)
	for _, ct := range criticalTargets {
		candidates = append(candidates, ct)
	}

	seenCandidate := make(map[string]bool)
	for _, target := range candidates {
		if seenCandidate[target] {
			continue
		}
		seenCandidate[target] = true

		res, err := ag.DijkstraShortestPath(compromisedIP, target)
		if err != nil {
			continue
		}
		if n := nodeSnapshot[target]; n != nil && n.NodeType == "host" {
			reachableSet[target] = true
		}
		for _, nodeID := range res.PathNodes {
			if n := nodeSnapshot[nodeID]; n != nil && n.IsChokePoint {
				chokeSet[nodeID] = true
			}
		}
		if n := nodeSnapshot[target]; n != nil && (n.Zone == "ot" || n.Zone == "pivot") {
			paths = append(paths, res)
		}
	}

	var reachableList []string
	var critList []string
	for h := range reachableSet {
		reachableList = append(reachableList, h)
		if n := nodeSnapshot[h]; n != nil && n.Zone == "ot" {
			critList = append(critList, h)
		}
	}
	sort.Strings(reachableList)
	sort.Strings(critList)

	var chokes []string
	for c := range chokeSet {
		chokes = append(chokes, c)
	}
	sort.Strings(chokes)

	blastPct := 0.0
	if len(allHosts) > 0 {
		blastPct = (float64(len(reachableList)) / float64(len(allHosts))) * 100.0
	}

	return &CompromiseSimulation{
		CompromisedIP:      compromisedIP,
		ReachableAssets:    reachableList,
		CriticalOTAssets:   critList,
		ChokePointsCrossed: chokes,
		ShortestPaths:      paths,
		BlastRadiusPct:     blastPct,
	}, nil
}

// SimulateBlock clones the graph, removes edges matching (srcCIDR -> dstCIDR on port),
// and computes the risk reduction percentage across IT-to-OT/host reachability paths.
func (ag *AttackGraph) SimulateBlock(spec BlockRuleSpec) (*BlockSimulationResult, error) {
	srcNet, err := parseCIDROrHost(spec.SrcCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid src-cidr %q: %w", spec.SrcCIDR, err)
	}
	dstNet, err := parseCIDROrHost(spec.DstCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid dst-cidr %q: %w", spec.DstCIDR, err)
	}
	if spec.Proto == "" {
		spec.Proto = "tcp"
	}

	baselineCount := ag.countReachablePairs(srcNet, dstNet)

	cloned := ag.Clone()
	cloned.applyBlockFilter(srcNet, dstNet, spec.Port)

	remainingCount := cloned.countReachablePairs(srcNet, dstNet)
	blocked := baselineCount - remainingCount
	if blocked < 0 {
		blocked = 0
	}

	reduction := 0.0
	if baselineCount > 0 {
		reduction = (float64(blocked) / float64(baselineCount)) * 100.0
	}

	return &BlockSimulationResult{
		Rule:                    spec,
		BaselineReachablePaths:  baselineCount,
		RemainingReachablePaths: remainingCount,
		BlockedPathsCount:       blocked,
		RiskReductionPct:        reduction,
	}, nil
}

func (ag *AttackGraph) countReachablePairs(srcNet, dstNet *net.IPNet) int {
	ag.mu.RLock()
	var srcs, dsts []string
	for id, n := range ag.nodes {
		if n.NodeType != "host" && n.NodeType != "service" {
			continue
		}
		hostIP := extractHostIP(id)
		ip := net.ParseIP(hostIP)
		if ip == nil {
			continue
		}
		if srcNet.Contains(ip) && n.NodeType == "host" {
			srcs = append(srcs, id)
		}
		if dstNet.Contains(ip) {
			dsts = append(dsts, id)
		}
	}
	ag.mu.RUnlock()

	count := 0
	for _, s := range srcs {
		for _, d := range dsts {
			if s == d {
				continue
			}
			if _, err := ag.DijkstraShortestPath(s, d); err == nil {
				count++
			}
		}
	}
	return count
}

func (ag *AttackGraph) applyBlockFilter(srcNet, dstNet *net.IPNet, port int) {
	ag.mu.Lock()
	defer ag.mu.Unlock()

	for from, edgeList := range ag.edges {
		fromIP := net.ParseIP(extractHostIP(from))
		var kept []GraphEdge

		for _, e := range edgeList {
			toIP := net.ParseIP(extractHostIP(e.To))
			drop := false

			// Match direct host->service edge or host->host/pivot edge where src/dst match CIDR and optional port.
			if fromIP != nil && toIP != nil && srcNet.Contains(fromIP) && dstNet.Contains(toIP) {
				if port == 0 || e.Port == port || extractPortFromID(e.To) == port {
					drop = true
				}
			}
			// Also allow blocking traversal into a subnet/pivot if source is in srcNet and target host has the blocked port.
			if !drop && fromIP != nil && srcNet.Contains(fromIP) && e.Rel == "pivots_to_ot" {
				if toIP != nil && dstNet.Contains(toIP) && (port == 0 || ag.hostHasPortLocked(e.To, port)) {
					drop = true
				}
			}

			if !drop {
				kept = append(kept, e)
			}
		}
		ag.edges[from] = kept
	}
}

func (ag *AttackGraph) hostHasPortLocked(hostID string, port int) bool {
	for _, e := range ag.edges[hostID] {
		if e.Port == port || extractPortFromID(e.To) == port {
			return true
		}
	}
	return false
}

// ExportFirewallRules renders containment rules in iptables, nftables, or cisco IOS ACL syntax.
func ExportFirewallRules(rules []BlockRuleSpec, format string) (string, error) {
	if len(rules) == 0 {
		return "", fmt.Errorf("no firewall rules provided")
	}
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	var sb strings.Builder

	switch fmtLower {
	case "iptables":
		sb.WriteString("# Falcon ToolKit v4.0.0 — Containment Rules (iptables)\n")
		for _, r := range rules {
			proto := fallbackProto(r.Proto)
			if r.Port > 0 {
				sb.WriteString(fmt.Sprintf("iptables -I FORWARD 1 -s %s -d %s -p %s --dport %d -j DROP\n",
					r.SrcCIDR, r.DstCIDR, proto, r.Port))
			} else {
				sb.WriteString(fmt.Sprintf("iptables -I FORWARD 1 -s %s -d %s -p %s -j DROP\n",
					r.SrcCIDR, r.DstCIDR, proto))
			}
		}

	case "nftables":
		sb.WriteString("#!/usr/sbin/nft -f\n# Falcon ToolKit v4.0.0 — Containment Rules (nftables)\n")
		for _, r := range rules {
			proto := fallbackProto(r.Proto)
			if r.Port > 0 {
				sb.WriteString(fmt.Sprintf("nft insert rule inet filter forward ip saddr %s ip daddr %s %s dport %d counter drop\n",
					r.SrcCIDR, r.DstCIDR, proto, r.Port))
			} else {
				sb.WriteString(fmt.Sprintf("nft insert rule inet filter forward ip saddr %s ip daddr %s counter drop\n",
					r.SrcCIDR, r.DstCIDR))
			}
		}

	case "cisco", "ios":
		sb.WriteString("! Falcon ToolKit v4.0.0 — Containment ACL (Cisco IOS Extended)\n")
		sb.WriteString("ip access-list extended FALCON_OT_CONTAINMENT\n")
		for _, r := range rules {
			proto := fallbackProto(r.Proto)
			srcIP, srcWild := cidrToCiscoWildcard(r.SrcCIDR)
			dstIP, dstWild := cidrToCiscoWildcard(r.DstCIDR)
			if r.Port > 0 {
				sb.WriteString(fmt.Sprintf(" deny %s %s %s %s %s eq %d\n",
					proto, srcIP, srcWild, dstIP, dstWild, r.Port))
			} else {
				sb.WriteString(fmt.Sprintf(" deny %s %s %s %s %s\n",
					proto, srcIP, srcWild, dstIP, dstWild))
			}
		}
		sb.WriteString(" permit ip any any\n")

	default:
		return "", fmt.Errorf("unsupported firewall format %q (expected iptables, nftables, or cisco)", format)
	}

	return sb.String(), nil
}

func fallbackProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "tcp"
	}
	return p
}

func parseCIDROrHost(raw string) (*net.IPNet, error) {
	clean := strings.TrimSpace(raw)
	if !strings.Contains(clean, "/") {
		ip := net.ParseIP(clean)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP %q", raw)
		}
		if ip.To4() != nil {
			clean += "/32"
		} else {
			clean += "/128"
		}
	}
	_, ipNet, err := net.ParseCIDR(clean)
	return ipNet, err
}

func extractHostIP(nodeID string) string {
	if host, _, err := net.SplitHostPort(nodeID); err == nil {
		return host
	}
	return nodeID
}

func extractPortFromID(nodeID string) int {
	if _, pStr, err := net.SplitHostPort(nodeID); err == nil {
		var p int
		_, _ = fmt.Sscanf(pStr, "%d", &p)
		return p
	}
	return 0
}

func cidrToCiscoWildcard(raw string) (string, string) {
	ipNet, err := parseCIDROrHost(raw)
	if err != nil || ipNet.IP.To4() == nil {
		return raw, "0.0.0.0"
	}
	ip4 := ipNet.IP.To4()
	mask := ipNet.Mask
	wild := fmt.Sprintf("%d.%d.%d.%d", ^mask[0], ^mask[1], ^mask[2], ^mask[3])
	return ip4.String(), wild
}
