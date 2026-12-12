# Changelog

All notable changes to **Falcon ToolKit** are documented in this file.

---

## [v4.0.0] - 2026-12-12

### Added
- **Desktop-Ready Decoupled Core (`internal/engine/`)**:
  - Separated all assessment, graph, drift, simulation, and rule logic from terminal I/O (`internal/engine/` and `internal/protocols/` never write directly to `stdout` or `stderr`).
  - Thread-safe `EventBus` (`internal/engine/eventbus.go`) emitting `target.discovered`, `service.identified`, `graph.updated`, `drift.detected`, `scan.progress`, and `scope.blocked`.
- **Isolated Workspaces (`internal/storage/workspaces.go`)**:
  - Added `ws create|use|list|delete <name>` to isolate SQLite databases (WAL + Foreign Keys), Scope Guard rules, and Baselines under `.falcon/workspaces/<name>/`.
- **Streaming API Bridge (`internal/api/`)**:
  - Upgraded `go run . serve` with real-time Server-Sent Events (SSE) at `GET /api/v1/events`.
  - Added `POST /api/v1/simulate`, `GET /api/v1/diff`, and `/api/v1/workspaces` endpoints alongside status, targets, matrix, scope, and graph routes.
- **Adaptive IT + OT Throttling Engine (`internal/engine/adaptive.go`)**:
  - Added `adaptive` speed profile (default for mixed networks): starts at `balanced` pacing on IT segments and automatically throttles per-target to `ot-safe` (4 workers, 10 req/s, 5s timeout) when an OT port or signature responds.
- **Expanded IT, Core Net, and OT/ICS Protocol Coverage (`internal/protocols/`)**:
  - **Core Net**: Passive/import L2 parsing (`ARP`, `LLDP`, `CDP` switch/VLAN mapping), pure-Go TCP Smart Traceroute, Egress Port Tester, DNS recursion auditing, and Deep TLS inspection (SANs, expiry, weak ciphers, SHA-256 cert fingerprint).
  - **IT Infrastructure**: Read-only fingerprinting for LDAP/LDAPS RootDSE, RDP X.224, WinRM `/wsman`, MSSQL TDS Pre-Login, PostgreSQL SSLRequest, Redis `PING`, Docker Engine API, and Kubernetes API, alongside SMB2/NTLMSSP, SNMP, SSH, and HTTP/S.
  - **OT/ICS**: Added read-only probes for OPC-UA Binary (`4840`), DNP3 Link Status (`20000`), IEC-104 `STARTDT` (`2404`), and MQTT (`1883`/`8883`), complementing Modbus TCP, Siemens S7comm, BACnet/IP, and EtherNet/IP.
- **IT-to-OT Pivot Detection (`internal/engine/graph.go`)**:
  - Automatically flags Dual-Homed Hosts, Jump/Bastion servers, and Historians bridging IT and OT zones as high-value Choke Points.
- **Behavioral Drift & What-If Simulator (`internal/engine/drift.go`, `simulator.go`)**:
  - Added `baseline save <name>` and `diff <baseline>` detecting rogue hosts, newly opened/closed ports, MAC changes, and TLS certificate SHA-256 changes.
  - Added `simulate compromise <ip>`, `simulate block <src-cidr> <dst-cidr> --port <p>`, and `export firewall --format iptables|nftables|cisco`.
- **Embedded YAML Signature Engine (`rules/` + `embed.FS`)**:
  - Added starter YAML signatures under `rules/it/`, `rules/net/`, and `rules/ot/` embedded directly into the binary via `go:embed`.
- **Scriptable CLI & Sharp REPL**:
  - Added global flags `--json`, `--jsonl`, `--quiet`, `--workspace <name>`, `--workers <n>`, and `--rate <n>`.
  - Added REPL aliases (`s` -> `scan`, `g` -> `graph`, `d` -> `diff`, `sim` -> `simulate`) and persistent cross-session history.
- **Documentation & Community Files**:
  - Added `CONTRIBUTING.md`, updated `README.md`, and refreshed `assets/demo.tape`.

### Changed
- Consolidated core assessment, scope, worker pool, graph, and identity fusion packages into `internal/engine/`.
- Updated `internal/report/exporter.go` to default to `adaptive` profile metadata and preserve automatic SHA-256 `.manifest.json` generation.
- Enforced strict zero-emoji ASCII indicators (`[+]`, `[-]`, `[!]`, `[*]`) across all UI, logs, reports, and documentation.
- Maintained `ergochat/readline` and `charmbracelet/lipgloss` for panic-free Windows/Linux/macOS terminal compatibility.

### Removed
- Removed legacy `internal/core/` package after migrating and upgrading all components into `internal/engine/`.
