package engine

import (
	"container/heap"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/falcon-toolkit/falcon/internal/storage"
)

// GraphEdge represents a directed weighted link between nodes.
type GraphEdge struct {
	To     string  `json:"to"`
	Rel    string  `json:"rel"`
	Weight float64 `json:"weight"`
	Port   int     `json:"port,omitempty"`
	Proto  string  `json:"proto,omitempty"`
}

// GraphNode represents an entity in the attack surface graph.
type GraphNode struct {
	ID           string            `json:"id"`
	Label        string            `json:"label"`
	NodeType     string            `json:"node_type"` // "host", "service", "subnet", "domain", "switch"
	Zone         string            `json:"zone,omitempty"` // "it", "ot", "dmz", "pivot"
	IsChokePoint bool              `json:"is_choke_point,omitempty"`
	ChokeReason  string            `json:"choke_reason,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

// AttackGraph models network exposure, IT-to-OT pivot choke points, and lateral movement pathways.
type AttackGraph struct {
	mu    sync.RWMutex
	nodes map[string]*GraphNode
	edges map[string][]GraphEdge
	bus   *EventBus
}

// NewAttackGraph initializes an empty graph.
func NewAttackGraph() *AttackGraph {
	return &AttackGraph{
		nodes: make(map[string]*GraphNode),
		edges: make(map[string][]GraphEdge),
	}
}

// SetEventBus attaches an EventBus so graph updates emit graph.updated events.
func (ag *AttackGraph) SetEventBus(bus *EventBus) {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	ag.bus = bus
}

// Clone returns an isolated deep copy of the graph for safe What-If simulations.
func (ag *AttackGraph) Clone() *AttackGraph {
	ag.mu.RLock()
	defer ag.mu.RUnlock()

	cp := NewAttackGraph()
	for k, n := range ag.nodes {
		attrs := make(map[string]string, len(n.Attributes))
		for ak, av := range n.Attributes {
			attrs[ak] = av
		}
		cp.nodes[k] = &GraphNode{
			ID:           n.ID,
			Label:        n.Label,
			NodeType:     n.NodeType,
			Zone:         n.Zone,
			IsChokePoint: n.IsChokePoint,
			ChokeReason:  n.ChokeReason,
			Attributes:   attrs,
		}
	}
	for k, list := range ag.edges {
		cloned := make([]GraphEdge, len(list))
		copy(cloned, list)
		cp.edges[k] = cloned
	}
	return cp
}

// AddNode registers a node in the graph.
func (ag *AttackGraph) AddNode(node *GraphNode) {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	ag.nodes[node.ID] = node
}

// AddEdge registers a directed weighted relationship.
func (ag *AttackGraph) AddEdge(from, to, rel string, weight float64) {
	ag.AddPortEdge(from, to, rel, weight, 0, "")
}

// AddPortEdge registers a directed weighted relationship tagged with port/protocol.
func (ag *AttackGraph) AddPortEdge(from, to, rel string, weight float64, port int, proto string) {
	ag.mu.Lock()
	defer ag.mu.Unlock()

	if _, ok := ag.nodes[from]; !ok {
		ag.nodes[from] = &GraphNode{ID: from, Label: from, NodeType: "unknown"}
	}
	if _, ok := ag.nodes[to]; !ok {
		ag.nodes[to] = &GraphNode{ID: to, Label: to, NodeType: "unknown"}
	}

	ag.edges[from] = append(ag.edges[from], GraphEdge{
		To:     to,
		Rel:    rel,
		Weight: weight,
		Port:   port,
		Proto:  proto,
	})
}

// AddBiEdge registers a bidirectional edge.
func (ag *AttackGraph) AddBiEdge(u, v, rel string, weight float64) {
	ag.AddEdge(u, v, rel, weight)
	ag.AddEdge(v, u, rel, weight)
}

type dijkstraItem struct {
	node  string
	dist  float64
	index int
}

type dijkstraPQ []*dijkstraItem

func (pq dijkstraPQ) Len() int           { return len(pq) }
func (pq dijkstraPQ) Less(i, j int) bool { return pq[i].dist < pq[j].dist }
func (pq dijkstraPQ) Swap(i, j int) {
	pq[i], pq[j] = pq[j], pq[i]
	pq[i].index = i
	pq[j].index = j
}
func (pq *dijkstraPQ) Push(x interface{}) {
	n := len(*pq)
	item := x.(*dijkstraItem)
	item.index = n
	*pq = append(*pq, item)
}
func (pq *dijkstraPQ) Pop() interface{} {
	old := *pq
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*pq = old[0 : n-1]
	return item
}

// PathStep represents a single hop in an attack path.
type PathStep struct {
	FromNode *GraphNode `json:"from_node"`
	ToNode   *GraphNode `json:"to_node"`
	Rel      string     `json:"relationship"`
	Weight   float64    `json:"weight"`
	Port     int        `json:"port,omitempty"`
}

// AttackPathResult contains the reconstructed exposure pathway.
type AttackPathResult struct {
	SourceID    string     `json:"source_id"`
	TargetID    string     `json:"target_id"`
	TotalWeight float64    `json:"total_weight"`
	HopCount    int        `json:"hop_count"`
	PathNodes   []string   `json:"path_nodes"`
	Steps       []PathStep `json:"steps"`
}

// DijkstraShortestPath computes the minimum exposure cost attack path between source and target.
func (ag *AttackGraph) DijkstraShortestPath(source, target string) (*AttackPathResult, error) {
	ag.mu.RLock()
	defer ag.mu.RUnlock()

	if _, ok := ag.nodes[source]; !ok {
		return nil, fmt.Errorf("source node '%s' not found in attack graph", source)
	}
	if _, ok := ag.nodes[target]; !ok {
		return nil, fmt.Errorf("target node '%s' not found in attack graph", target)
	}

	dist := make(map[string]float64)
	prev := make(map[string]string)
	prevEdge := make(map[string]GraphEdge)

	for id := range ag.nodes {
		dist[id] = math.Inf(1)
	}
	dist[source] = 0

	pq := &dijkstraPQ{}
	heap.Init(pq)
	heap.Push(pq, &dijkstraItem{node: source, dist: 0})

	for pq.Len() > 0 {
		curr := heap.Pop(pq).(*dijkstraItem)
		u := curr.node

		if u == target {
			break
		}
		if curr.dist > dist[u] {
			continue
		}

		for _, edge := range ag.edges[u] {
			v := edge.To
			alt := dist[u] + edge.Weight
			if alt < dist[v] {
				dist[v] = alt
				prev[v] = u
				prevEdge[v] = edge
				heap.Push(pq, &dijkstraItem{node: v, dist: alt})
			}
		}
	}

	if math.IsInf(dist[target], 1) {
		return nil, fmt.Errorf("no path found between '%s' and '%s'", source, target)
	}

	var pathNodes []string
	curr := target
	for curr != "" {
		pathNodes = append([]string{curr}, pathNodes...)
		curr = prev[curr]
	}

	res := &AttackPathResult{
		SourceID:    source,
		TargetID:    target,
		TotalWeight: dist[target],
		HopCount:    len(pathNodes) - 1,
		PathNodes:   pathNodes,
	}

	for i := 0; i < len(pathNodes)-1; i++ {
		u := pathNodes[i]
		v := pathNodes[i+1]
		e := prevEdge[v]
		res.Steps = append(res.Steps, PathStep{
			FromNode: ag.nodes[u],
			ToNode:   ag.nodes[v],
			Rel:      e.Rel,
			Weight:   e.Weight,
			Port:     e.Port,
		})
	}

	return res, nil
}

// BuildFromStorage populates the attack graph from targets, observations, identities, and L2 links,
// and performs IT-to-OT Pivot / Choke Point detection.
func (ag *AttackGraph) BuildFromStorage(db *storage.DB) error {
	if db == nil {
		return nil
	}
	targets, err := db.ListTargets()
	if err != nil {
		return err
	}

	obsList, err := db.ListObservations()
	if err != nil {
		return err
	}

	identities, err := db.ListIdentities()
	if err != nil {
		return err
	}

	l2Links, _ := db.ListL2Links()

	ag.mu.Lock()
	bus := ag.bus
	ag.nodes = make(map[string]*GraphNode)
	ag.edges = make(map[string][]GraphEdge)

	hostServices := make(map[string][]storage.Observation)
	hostTags := make(map[string]string)

	// 1. Add targets and subnet/VLAN memberships
	for _, t := range targets {
		label := t.IP
		if t.Hostname != "" {
			label = fmt.Sprintf("%s (%s)", t.IP, t.Hostname)
		}
		hostTags[t.IP] = strings.ToLower(t.Tags + " " + t.Hostname)
		ag.nodes[t.IP] = &GraphNode{
			ID:       t.IP,
			Label:    label,
			NodeType: "host",
			Zone:     inferInitialZone(t.Tags, t.Hostname),
			Attributes: map[string]string{
				"tags":     t.Tags,
				"hostname": t.Hostname,
			},
		}

		if subID := subnetID(t.IP); subID != "" {
			if _, ok := ag.nodes[subID]; !ok {
				ag.nodes[subID] = &GraphNode{
					ID:       subID,
					Label:    strings.TrimPrefix(subID, "subnet-"),
					NodeType: "subnet",
				}
			}
			ag.edges[subID] = append(ag.edges[subID], GraphEdge{
				To:     t.IP,
				Rel:    "routes_to",
				Weight: 1.5,
			})
			ag.edges[t.IP] = append(ag.edges[t.IP], GraphEdge{
				To:     subID,
				Rel:    "member_of",
				Weight: 1.5,
			})
		}
	}

	// 2. Correlate IT, Core Net, and OT/ICS service nodes
	for _, o := range obsList {
		if o.State != "open" {
			continue
		}
		hostServices[o.TargetIP] = append(hostServices[o.TargetIP], o)

		if _, ok := ag.nodes[o.TargetIP]; !ok {
			ag.nodes[o.TargetIP] = &GraphNode{
				ID:       o.TargetIP,
				Label:    o.TargetIP,
				NodeType: "host",
				Zone:     "it",
			}
		}

		serviceID := fmt.Sprintf("%s:%d", o.TargetIP, o.Port)
		weight := serviceWeight(o.Service, o.Port)
		zone := "it"
		if isOTService(o.Service, o.Port) {
			zone = "ot"
			ag.nodes[o.TargetIP].Zone = "ot"
		}

		ag.nodes[serviceID] = &GraphNode{
			ID:       serviceID,
			Label:    fmt.Sprintf("%s/%s", o.Service, o.Proto),
			NodeType: "service",
			Zone:     zone,
			Attributes: map[string]string{
				"banner":      o.Banner,
				"cert_sha256": o.CertSHA256,
			},
		}

		ag.edges[o.TargetIP] = append(ag.edges[o.TargetIP], GraphEdge{
			To:     serviceID,
			Rel:    "exposes",
			Weight: weight,
			Port:   o.Port,
			Proto:  o.Proto,
		})
	}

	// 3. Connect domain trusts
	for _, idn := range identities {
		if idn.Domain != "" {
			domID := fmt.Sprintf("domain-%s", idn.Domain)
			if _, ok := ag.nodes[domID]; !ok {
				ag.nodes[domID] = &GraphNode{
					ID:       domID,
					Label:    idn.Domain,
					NodeType: "domain",
				}
			}
			ag.edges[idn.PrimaryIP] = append(ag.edges[idn.PrimaryIP], GraphEdge{
				To:     domID,
				Rel:    "joined_to",
				Weight: 2.0,
			})
			ag.edges[domID] = append(ag.edges[domID], GraphEdge{
				To:     idn.PrimaryIP,
				Rel:    "trusts_member",
				Weight: 2.0,
			})
		}
	}

	// 4. Connect L2 switch / VLAN links
	hostVLANs := make(map[string]map[int]bool)
	for _, link := range l2Links {
		if link.RemoteDevice != "" && link.RemoteDevice != "arp-neighbor" {
			swID := fmt.Sprintf("switch-%s", link.RemoteDevice)
			if _, ok := ag.nodes[swID]; !ok {
				ag.nodes[swID] = &GraphNode{
					ID:       swID,
					Label:    link.RemoteDevice,
					NodeType: "switch",
				}
			}
			if link.LocalIP != "" {
				ag.edges[link.LocalIP] = append(ag.edges[link.LocalIP], GraphEdge{
					To:     swID,
					Rel:    "connected_to",
					Weight: 1.0,
				})
				ag.edges[swID] = append(ag.edges[swID], GraphEdge{
					To:     link.LocalIP,
					Rel:    "switches_to",
					Weight: 1.0,
				})
			}
		}
		if link.LocalIP != "" && link.VLANID > 0 {
			if hostVLANs[link.LocalIP] == nil {
				hostVLANs[link.LocalIP] = make(map[int]bool)
			}
			hostVLANs[link.LocalIP][link.VLANID] = true
		}
	}

	// 5. IT-to-OT Pivot Detection (Choke Points: Dual-Homed Hosts, Jump/Bastion Servers, Historians)
	hasOTZone := false
	var otHosts []string
	for id, n := range ag.nodes {
		if n.NodeType == "host" && n.Zone == "ot" {
			hasOTZone = true
			otHosts = append(otHosts, id)
		}
	}

	for id, n := range ag.nodes {
		if n.NodeType != "host" {
			continue
		}
		reasons := detectChokePointReasons(id, hostTags[id], hostServices[id], hostVLANs[id], hasOTZone)
		if len(reasons) > 0 {
			n.IsChokePoint = true
			n.ChokeReason = strings.Join(reasons, "; ")
			n.Zone = "pivot"
			if n.Attributes == nil {
				n.Attributes = make(map[string]string)
			}
			n.Attributes["choke_point"] = "true"
			n.Attributes["choke_reason"] = n.ChokeReason

			// Pivot nodes bridge toward OT targets for blast-radius & path modeling.
			for _, otIP := range otHosts {
				if otIP != id {
					ag.edges[id] = append(ag.edges[id], GraphEdge{
						To:     otIP,
						Rel:    "pivots_to_ot",
						Weight: 1.5,
					})
				}
			}
		}
	}

	nodeCount := len(ag.nodes)
	edgeCount := 0
	for _, el := range ag.edges {
		edgeCount += len(el)
	}
	ag.mu.Unlock()

	if bus != nil {
		bus.Publish(Event{
			Type:    EventGraphUpdated,
			Message: fmt.Sprintf("Attack graph rebuilt (%d nodes, %d edges)", nodeCount, edgeCount),
			Data: map[string]interface{}{
				"nodes": nodeCount,
				"edges": edgeCount,
			},
		})
	}

	return nil
}

// ListChokePoints returns all host nodes flagged as IT-to-OT Choke Points.
func (ag *AttackGraph) ListChokePoints() []GraphNode {
	ag.mu.RLock()
	defer ag.mu.RUnlock()

	var list []GraphNode
	for _, n := range ag.nodes {
		if n.IsChokePoint {
			list = append(list, *n)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID < list[j].ID
	})
	return list
}

// Snapshot returns all current graph nodes and flattened edges.
func (ag *AttackGraph) Snapshot() ([]GraphNode, []storage.GraphEdge) {
	ag.mu.RLock()
	defer ag.mu.RUnlock()

	nodes := make([]GraphNode, 0, len(ag.nodes))
	for _, n := range ag.nodes {
		nodes = append(nodes, *n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].ID < nodes[j].ID
	})

	var edges []storage.GraphEdge
	for from, edgeList := range ag.edges {
		for _, e := range edgeList {
			edges = append(edges, storage.GraphEdge{
				SourceID: from,
				TargetID: e.To,
				RelType:  e.Rel,
				Weight:   e.Weight,
			})
		}
	}
	return nodes, edges
}

func inferInitialZone(tags, hostname string) string {
	combined := strings.ToLower(tags + " " + hostname)
	if strings.Contains(combined, "ot") || strings.Contains(combined, "ics") ||
		strings.Contains(combined, "plc") || strings.Contains(combined, "rtu") {
		return "ot"
	}
	return "it"
}

func subnetID(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	return fmt.Sprintf("subnet-%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
}

func isOTService(service string, port int) bool {
	switch port {
	case 502, 102, 47808, 44818, 4840, 20000, 2404, 1883, 8883:
		return true
	}
	s := strings.ToLower(service)
	return strings.Contains(s, "modbus") || strings.Contains(s, "s7") ||
		strings.Contains(s, "bacnet") || strings.Contains(s, "ethernet/ip") ||
		strings.Contains(s, "opc-ua") || strings.Contains(s, "dnp3") ||
		strings.Contains(s, "iec-104") || strings.Contains(s, "mqtt")
}

func serviceWeight(service string, port int) float64 {
	if isOTService(service, port) {
		switch port {
		case 502, 102, 20000, 2404:
			return 1.0
		default:
			return 1.5
		}
	}
	switch port {
	case 445, 3389, 5985, 5986, 2375, 6379:
		return 2.0
	case 22, 1433, 5432, 6443:
		return 3.0
	default:
		return 4.5
	}
}

func detectChokePointReasons(ip, tagText string, services []storage.Observation, vlans map[int]bool, hasOTZone bool) []string {
	var reasons []string
	hasRemoteAdmin := false
	hasDBOrHistorian := false
	hasIT := false
	hasOT := false

	for _, s := range services {
		if isOTService(s.Service, s.Port) {
			hasOT = true
		} else {
			hasIT = true
		}
		switch s.Port {
		case 22, 3389, 5985, 5986:
			hasRemoteAdmin = true
		case 1433, 5432, 4840:
			hasDBOrHistorian = true
		}
	}

	if len(vlans) > 1 || strings.Contains(tagText, "dual-homed") || strings.Contains(tagText, "dualhomed") || (hasIT && hasOT) {
		reasons = append(reasons, "Dual-Homed IT/OT Bridge Host")
	}
	if strings.Contains(tagText, "jump") || strings.Contains(tagText, "bastion") || (hasRemoteAdmin && (hasOTZone || strings.Contains(tagText, "ot"))) {
		if strings.Contains(tagText, "jump") || strings.Contains(tagText, "bastion") || hasRemoteAdmin {
			reasons = append(reasons, "Jump/Bastion Server")
		}
	}
	if strings.Contains(tagText, "historian") || strings.Contains(tagText, "scada") || (hasDBOrHistorian && (hasOTZone || strings.Contains(tagText, "ot"))) {
		if strings.Contains(tagText, "historian") || hasDBOrHistorian {
			reasons = append(reasons, "OT Historian / Data Collector")
		}
	}
	_ = ip
	return reasons
}
