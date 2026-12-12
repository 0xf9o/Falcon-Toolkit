package storage

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// ScopeRule represents an authorized or excluded operational network boundary.
type ScopeRule struct {
	ID        string    `json:"id"`
	Pattern   string    `json:"pattern"`
	RuleType  string    `json:"rule_type"` // "include" or "exclude"
	CreatedAt time.Time `json:"created_at"`
}

// Target represents a network asset under assessment.
type Target struct {
	ID        string    `json:"id"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname,omitempty"`
	Status    string    `json:"status"` // "pending", "active", "scanned"
	Tags      string    `json:"tags,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Observation represents reachability matrix port/service findings.
type Observation struct {
	ID         string    `json:"id"`
	TargetIP   string    `json:"target_ip"`
	Port       int       `json:"port"`
	Proto      string    `json:"proto"` // "tcp", "udp"
	State      string    `json:"state"` // "open", "closed", "filtered"
	Service    string    `json:"service"`
	Banner     string    `json:"banner,omitempty"`
	CertSHA256 string    `json:"cert_sha256,omitempty"`
	ProbedAt   time.Time `json:"probed_at"`
}

// BaselineMeta describes a named network snapshot stored in SQLite.
type BaselineMeta struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// BaselineRecord holds a full serialized snapshot for drift comparison.
type BaselineRecord struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	CreatedAt    time.Time `json:"created_at"`
	SnapshotJSON string    `json:"snapshot_json"`
}

// L2Link represents passive or imported Layer 2 neighbor/VLAN topology data.
type L2Link struct {
	ID           string    `json:"id"`
	LocalIP      string    `json:"local_ip"`
	RemoteDevice string    `json:"remote_device"`
	RemotePort   string    `json:"remote_port,omitempty"`
	VLANID       int       `json:"vlan_id,omitempty"`
	MACAddress   string    `json:"mac_address,omitempty"`
	Proto        string    `json:"proto"` // "arp", "lldp", "cdp"
	DiscoveredAt time.Time `json:"discovered_at"`
}

// Identity represents a multi-attribute correlated host entity.
type Identity struct {
	ID          string    `json:"id"`
	PrimaryIP   string    `json:"primary_ip"`
	MACAddress  string    `json:"mac_address,omitempty"`
	Hostname    string    `json:"hostname,omitempty"`
	NetBIOSName string    `json:"netbios_name,omitempty"`
	Domain      string    `json:"domain,omitempty"`
	OSInfo      string    `json:"os_info,omitempty"`
	Confidence  string    `json:"confidence"` // "LOW", "MEDIUM", "HIGH", "AUTHORITATIVE"
	UpdatedAt   time.Time `json:"updated_at"`
}

// IdentityDrift logs changes in host telemetry over time.
type IdentityDrift struct {
	ID          int64     `json:"id"`
	IdentityID  string    `json:"identity_id"`
	IP          string    `json:"ip"`
	Description string    `json:"description"`
	DetectedAt  time.Time `json:"detected_at"`
}

// GraphNode represents an entity in the exposure attack graph.
type GraphNode struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	NodeType   string `json:"node_type"` // "host", "service", "subnet", "domain"
	Attributes string `json:"attributes,omitempty"`
}

// GraphEdge represents a relationship in the exposure attack graph.
type GraphEdge struct {
	ID       string  `json:"id"`
	SourceID string  `json:"source_id"`
	TargetID string  `json:"target_id"`
	RelType  string  `json:"rel_type"` // "routes_to", "runs_service", "trusts", "exposes"
	Weight   float64 `json:"weight"`
}

// DB wraps an authoritative pure-Go SQLite connection.
type DB struct {
	db   *sql.DB
	path string
	mu   sync.RWMutex
}

// Open initializes or connects to a pure-Go SQLite database.
func Open(dbPath string) (*DB, error) {
	if dbPath == "" {
		dbPath = "falcon.db"
	}

	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("creating db directory: %w", err)
		}
	}

	// modernc.org/sqlite connection string with WAL and busy timeout
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", dbPath)
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite database: %w", err)
	}

	if err := sdb.Ping(); err != nil {
		_ = sdb.Close()
		return nil, fmt.Errorf("pinging sqlite database: %w", err)
	}

	instance := &DB{
		db:   sdb,
		path: dbPath,
	}

	if err := instance.migrate(); err != nil {
		_ = sdb.Close()
		return nil, fmt.Errorf("running schema migrations: %w", err)
	}

	return instance, nil
}

// Close closes the underlying database handle.
func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.db != nil {
		return d.db.Close()
	}
	return nil
}

// Path returns the SQLite file path.
func (d *DB) Path() string {
	return d.path
}

// Ping checks if the database connection is alive.
func (d *DB) Ping() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.db == nil {
		return fmt.Errorf("database not open")
	}
	return d.db.Ping()
}

// CheckIntegrity executes PRAGMA integrity_check on the database.
func (d *DB) CheckIntegrity() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.db == nil {
		return fmt.Errorf("database not open")
	}
	var res string
	if err := d.db.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		return err
	}
	if !strings.EqualFold(res, "ok") {
		return fmt.Errorf("integrity check reported: %s", res)
	}
	return nil
}

func (d *DB) migrate() error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS scope_rules (
			id TEXT PRIMARY KEY,
			pattern TEXT NOT NULL UNIQUE,
			rule_type TEXT NOT NULL,
			created_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS targets (
			id TEXT PRIMARY KEY,
			ip TEXT NOT NULL UNIQUE,
			hostname TEXT DEFAULT '',
			status TEXT NOT NULL,
			tags TEXT DEFAULT '',
			first_seen DATETIME NOT NULL,
			last_seen DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS observations (
			id TEXT PRIMARY KEY,
			target_ip TEXT NOT NULL,
			port INTEGER NOT NULL,
			proto TEXT NOT NULL,
			state TEXT NOT NULL,
			service TEXT NOT NULL,
			banner TEXT DEFAULT '',
			cert_sha256 TEXT DEFAULT '',
			probed_at DATETIME NOT NULL,
			UNIQUE(target_ip, port, proto)
		);`,
		`CREATE TABLE IF NOT EXISTS baselines (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			created_at DATETIME NOT NULL,
			snapshot_json TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS l2_links (
			id TEXT PRIMARY KEY,
			local_ip TEXT NOT NULL,
			remote_device TEXT NOT NULL,
			remote_port TEXT DEFAULT '',
			vlan_id INTEGER DEFAULT 0,
			mac_address TEXT DEFAULT '',
			proto TEXT NOT NULL,
			discovered_at DATETIME NOT NULL,
			UNIQUE(local_ip, remote_device, remote_port, proto)
		);`,
		`CREATE TABLE IF NOT EXISTS identities (
			id TEXT PRIMARY KEY,
			primary_ip TEXT NOT NULL UNIQUE,
			mac_address TEXT DEFAULT '',
			hostname TEXT DEFAULT '',
			netbios_name TEXT DEFAULT '',
			domain TEXT DEFAULT '',
			os_info TEXT DEFAULT '',
			confidence TEXT NOT NULL,
			updated_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS identity_drifts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			identity_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			description TEXT NOT NULL,
			detected_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS graph_nodes (
			id TEXT PRIMARY KEY,
			label TEXT NOT NULL,
			node_type TEXT NOT NULL,
			attributes TEXT DEFAULT ''
		);`,
		`CREATE TABLE IF NOT EXISTS graph_edges (
			id TEXT PRIMARY KEY,
			source_id TEXT NOT NULL,
			target_id TEXT NOT NULL,
			rel_type TEXT NOT NULL,
			weight REAL NOT NULL,
			UNIQUE(source_id, target_id, rel_type)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_obs_ip ON observations(target_ip);`,
		`CREATE INDEX IF NOT EXISTS idx_targets_ip ON targets(ip);`,
	}

	for _, query := range queries {
		if _, err := d.db.Exec(query); err != nil {
			return fmt.Errorf("executing migration query: %w", err)
		}
	}

	// Safe incremental column additions for existing v4 databases.
	_ = d.ensureColumn("observations", "cert_sha256", "TEXT DEFAULT ''")

	return nil
}

func (d *DB) ensureColumn(table, column, colDef string) error {
	rows, err := d.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if strings.EqualFold(name, column) {
			return nil
		}
	}
	_, err = d.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, colDef))
	return err
}

// AddScope inserts or updates an authorization scope rule.
func (d *DB) AddScope(pattern, ruleType string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	pattern = strings.TrimSpace(pattern)
	ruleType = strings.ToLower(strings.TrimSpace(ruleType))
	if ruleType != "exclude" {
		ruleType = "include"
	}

	id := fmt.Sprintf("scope-%s", strings.ReplaceAll(pattern, "/", "_"))
	query := `INSERT INTO scope_rules (id, pattern, rule_type, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(pattern) DO UPDATE SET rule_type=excluded.rule_type;`
	_, err := d.db.Exec(query, id, pattern, ruleType, time.Now().UTC())
	return err
}

// RemoveScope deletes a scope rule.
func (d *DB) RemoveScope(pattern string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec("DELETE FROM scope_rules WHERE pattern = ?", strings.TrimSpace(pattern))
	return err
}

// ClearScope removes all scope rules.
func (d *DB) ClearScope() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec("DELETE FROM scope_rules")
	return err
}

// ListScope returns all configured scope rules.
func (d *DB) ListScope() ([]ScopeRule, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, pattern, rule_type, created_at FROM scope_rules ORDER BY created_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ScopeRule
	for rows.Next() {
		var s ScopeRule
		if err := rows.Scan(&s.ID, &s.Pattern, &s.RuleType, &s.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, s)
	}
	return list, rows.Err()
}

// AddTarget inserts or updates an assessment target.
func (d *DB) AddTarget(ip, hostname, tags string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	ip = strings.TrimSpace(ip)
	hostname = strings.TrimSpace(hostname)
	tags = strings.TrimSpace(tags)
	id := fmt.Sprintf("tgt-%s", strings.ReplaceAll(ip, ".", "-"))
	now := time.Now().UTC()

	query := `INSERT INTO targets (id, ip, hostname, status, tags, first_seen, last_seen)
		VALUES (?, ?, ?, 'pending', ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET 
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE targets.hostname END,
			tags = CASE WHEN excluded.tags != '' THEN excluded.tags ELSE targets.tags END,
			last_seen = excluded.last_seen;`
	_, err := d.db.Exec(query, id, ip, hostname, tags, now, now)
	return err
}

// RemoveTarget deletes a target by IP.
func (d *DB) RemoveTarget(ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec("DELETE FROM targets WHERE ip = ?", strings.TrimSpace(ip))
	return err
}

// ClearTargets removes all recorded targets.
func (d *DB) ClearTargets() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec("DELETE FROM targets")
	return err
}

// ListTargets returns all recorded targets.
func (d *DB) ListTargets() ([]Target, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, ip, hostname, status, tags, first_seen, last_seen FROM targets ORDER BY ip ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Target
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.ID, &t.IP, &t.Hostname, &t.Status, &t.Tags, &t.FirstSeen, &t.LastSeen); err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	return list, rows.Err()
}

// UpdateTargetStatus sets target audit status.
func (d *DB) UpdateTargetStatus(ip, status string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec("UPDATE targets SET status = ?, last_seen = ? WHERE ip = ?", status, time.Now().UTC(), strings.TrimSpace(ip))
	return err
}

// SaveObservation records or updates a service/port observation.
func (d *DB) SaveObservation(obs Observation) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if obs.ID == "" {
		obs.ID = fmt.Sprintf("obs-%s-%d-%s", strings.ReplaceAll(obs.TargetIP, ".", "-"), obs.Port, obs.Proto)
	}
	if obs.ProbedAt.IsZero() {
		obs.ProbedAt = time.Now().UTC()
	}

	query := `INSERT INTO observations (id, target_ip, port, proto, state, service, banner, cert_sha256, probed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_ip, port, proto) DO UPDATE SET
			state = excluded.state,
			service = excluded.service,
			banner = excluded.banner,
			cert_sha256 = CASE WHEN excluded.cert_sha256 != '' THEN excluded.cert_sha256 ELSE observations.cert_sha256 END,
			probed_at = excluded.probed_at;`
	_, err := d.db.Exec(query, obs.ID, obs.TargetIP, obs.Port, obs.Proto, obs.State, obs.Service, obs.Banner, obs.CertSHA256, obs.ProbedAt)
	return err
}

// ListObservations returns all recorded reachability matrix entries.
func (d *DB) ListObservations() ([]Observation, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, target_ip, port, proto, state, service, banner, cert_sha256, probed_at FROM observations ORDER BY target_ip ASC, port ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Observation
	for rows.Next() {
		var o Observation
		if err := rows.Scan(&o.ID, &o.TargetIP, &o.Port, &o.Proto, &o.State, &o.Service, &o.Banner, &o.CertSHA256, &o.ProbedAt); err != nil {
			return nil, err
		}
		list = append(list, o)
	}
	return list, rows.Err()
}

// SaveIdentity stores or updates a fused identity record.
func (d *DB) SaveIdentity(ident Identity) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if ident.ID == "" {
		ident.ID = fmt.Sprintf("id-%s", strings.ReplaceAll(ident.PrimaryIP, ".", "-"))
	}
	if ident.UpdatedAt.IsZero() {
		ident.UpdatedAt = time.Now().UTC()
	}

	query := `INSERT INTO identities (id, primary_ip, mac_address, hostname, netbios_name, domain, os_info, confidence, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(primary_ip) DO UPDATE SET
			mac_address = CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE identities.mac_address END,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE identities.hostname END,
			netbios_name = CASE WHEN excluded.netbios_name != '' THEN excluded.netbios_name ELSE identities.netbios_name END,
			domain = CASE WHEN excluded.domain != '' THEN excluded.domain ELSE identities.domain END,
			os_info = CASE WHEN excluded.os_info != '' THEN excluded.os_info ELSE identities.os_info END,
			confidence = excluded.confidence,
			updated_at = excluded.updated_at;`
	_, err := d.db.Exec(query, ident.ID, ident.PrimaryIP, ident.MACAddress, ident.Hostname, ident.NetBIOSName, ident.Domain, ident.OSInfo, ident.Confidence, ident.UpdatedAt)
	return err
}

// ListIdentities returns all fused identity records.
func (d *DB) ListIdentities() ([]Identity, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, primary_ip, mac_address, hostname, netbios_name, domain, os_info, confidence, updated_at FROM identities ORDER BY primary_ip ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Identity
	for rows.Next() {
		var i Identity
		if err := rows.Scan(&i.ID, &i.PrimaryIP, &i.MACAddress, &i.Hostname, &i.NetBIOSName, &i.Domain, &i.OSInfo, &i.Confidence, &i.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, i)
	}
	return list, rows.Err()
}

// SaveGraphNode inserts or updates a graph node.
func (d *DB) SaveGraphNode(node GraphNode) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	query := `INSERT INTO graph_nodes (id, label, node_type, attributes)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			label = excluded.label,
			node_type = excluded.node_type,
			attributes = excluded.attributes;`
	_, err := d.db.Exec(query, node.ID, node.Label, node.NodeType, node.Attributes)
	return err
}

// SaveGraphEdge inserts or updates a graph edge.
func (d *DB) SaveGraphEdge(edge GraphEdge) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if edge.ID == "" {
		edge.ID = fmt.Sprintf("edge-%s-%s-%s", edge.SourceID, edge.TargetID, edge.RelType)
	}

	query := `INSERT INTO graph_edges (id, source_id, target_id, rel_type, weight)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(source_id, target_id, rel_type) DO UPDATE SET
			weight = excluded.weight;`
	_, err := d.db.Exec(query, edge.ID, edge.SourceID, edge.TargetID, edge.RelType, edge.Weight)
	return err
}

// ListGraph returns all nodes and edges from storage.
func (d *DB) ListGraph() ([]GraphNode, []GraphEdge, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	nRows, err := d.db.Query("SELECT id, label, node_type, attributes FROM graph_nodes")
	if err != nil {
		return nil, nil, err
	}
	defer nRows.Close()

	var nodes []GraphNode
	for nRows.Next() {
		var n GraphNode
		if err := nRows.Scan(&n.ID, &n.Label, &n.NodeType, &n.Attributes); err != nil {
			return nil, nil, err
		}
		nodes = append(nodes, n)
	}

	eRows, err := d.db.Query("SELECT id, source_id, target_id, rel_type, weight FROM graph_edges")
	if err != nil {
		return nil, nil, err
	}
	defer eRows.Close()

	var edges []GraphEdge
	for eRows.Next() {
		var e GraphEdge
		if err := eRows.Scan(&e.ID, &e.SourceID, &e.TargetID, &e.RelType, &e.Weight); err != nil {
			return nil, nil, err
		}
		edges = append(edges, e)
	}

	return nodes, edges, nil
}


// SaveIdentityDrift persists an identity drift event.
func (d *DB) SaveIdentityDrift(drift IdentityDrift) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if drift.DetectedAt.IsZero() {
		drift.DetectedAt = time.Now().UTC()
	}
	_, err := d.db.Exec(
		`INSERT INTO identity_drifts (identity_id, ip, description, detected_at) VALUES (?, ?, ?, ?)`,
		drift.IdentityID, drift.IP, drift.Description, drift.DetectedAt,
	)
	return err
}

// ListIdentityDrifts returns recorded identity drift events, newest first.
func (d *DB) ListIdentityDrifts() ([]IdentityDrift, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, identity_id, ip, description, detected_at FROM identity_drifts ORDER BY detected_at DESC, id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []IdentityDrift
	for rows.Next() {
		var dr IdentityDrift
		if err := rows.Scan(&dr.ID, &dr.IdentityID, &dr.IP, &dr.Description, &dr.DetectedAt); err != nil {
			return nil, err
		}
		list = append(list, dr)
	}
	return list, rows.Err()
}

// SaveBaseline stores or replaces a named network snapshot in SQLite.
func (d *DB) SaveBaseline(name, snapshotJSON string) (*BaselineMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	clean := strings.TrimSpace(name)
	if clean == "" {
		return nil, fmt.Errorf("baseline name is required")
	}

	now := time.Now().UTC()
	id := fmt.Sprintf("base-%s", strings.ReplaceAll(clean, " ", "_"))
	query := `INSERT INTO baselines (id, name, created_at, snapshot_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			created_at = excluded.created_at,
			snapshot_json = excluded.snapshot_json;`
	if _, err := d.db.Exec(query, id, clean, now, snapshotJSON); err != nil {
		return nil, err
	}
	return &BaselineMeta{ID: id, Name: clean, CreatedAt: now}, nil
}

// GetBaseline retrieves a named baseline snapshot.
func (d *DB) GetBaseline(name string) (*BaselineRecord, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var rec BaselineRecord
	err := d.db.QueryRow(
		"SELECT id, name, created_at, snapshot_json FROM baselines WHERE name = ?",
		strings.TrimSpace(name),
	).Scan(&rec.ID, &rec.Name, &rec.CreatedAt, &rec.SnapshotJSON)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// ListBaselines lists all saved baseline snapshots.
func (d *DB) ListBaselines() ([]BaselineMeta, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, name, created_at FROM baselines ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []BaselineMeta
	for rows.Next() {
		var m BaselineMeta
		if err := rows.Scan(&m.ID, &m.Name, &m.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

// SaveL2Link records a passive or imported Layer 2 neighbor / VLAN association.
func (d *DB) SaveL2Link(link L2Link) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if link.ID == "" {
		link.ID = fmt.Sprintf("l2-%s-%s-%s", link.LocalIP, link.RemoteDevice, link.Proto)
	}
	if link.DiscoveredAt.IsZero() {
		link.DiscoveredAt = time.Now().UTC()
	}

	query := `INSERT INTO l2_links (id, local_ip, remote_device, remote_port, vlan_id, mac_address, proto, discovered_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(local_ip, remote_device, remote_port, proto) DO UPDATE SET
			vlan_id = CASE WHEN excluded.vlan_id > 0 THEN excluded.vlan_id ELSE l2_links.vlan_id END,
			mac_address = CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE l2_links.mac_address END,
			discovered_at = excluded.discovered_at;`
	_, err := d.db.Exec(query, link.ID, link.LocalIP, link.RemoteDevice, link.RemotePort, link.VLANID, link.MACAddress, link.Proto, link.DiscoveredAt)
	return err
}

// ListL2Links returns all recorded Layer 2 topology links.
func (d *DB) ListL2Links() ([]L2Link, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.db.Query("SELECT id, local_ip, remote_device, remote_port, vlan_id, mac_address, proto, discovered_at FROM l2_links ORDER BY local_ip ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []L2Link
	for rows.Next() {
		var l L2Link
		if err := rows.Scan(&l.ID, &l.LocalIP, &l.RemoteDevice, &l.RemotePort, &l.VLANID, &l.MACAddress, &l.Proto, &l.DiscoveredAt); err != nil {
			return nil, err
		}
		list = append(list, l)
	}
	return list, rows.Err()
}
