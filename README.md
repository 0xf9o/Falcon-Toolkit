<div align="center">

  <h1>FALCON TOOLKIT</h1>
  <p><strong>Unified IT, Core Network &amp; Industrial OT/ICS Assessment Engine (v4.0.0)</strong></p>
  <p>
    <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v4.0.0-00D2FF?style=flat-square" alt="Version v4.0.0" /></a>
    <a href="https://golang.org"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.22+" /></a>
    <a href="#"><img src="https://img.shields.io/badge/CGO-disabled-10B981?style=flat-square" alt="CGO disabled" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-6366F1?style=flat-square" alt="Apache 2.0 License" /></a>
  </p>
  <p>
    <a href="#overview">Overview</a> |
    <a href="#architecture">Architecture</a> |
    <a href="#capabilities-matrix">Capabilities</a> |
    <a href="#ot-safety-profiles">Safety Profiles</a> |
    <a href="#quick-start--end-to-end-workflow">Quick Start</a> |
    <a href="#command-reference">Commands</a> |
    <a href="#rest-api--sse-event-streaming">API &amp; SSE</a> |
    <a href="#custom-yaml-rules">YAML Rules</a>
  </p>
  <br />
  <img src="assets/demo.gif" alt="Falcon ToolKit v4.0.0 Demo" width="90%" />
</div>

---

## Overview

Falcon ToolKit v4.0.0 is a pure-Go, zero-CGO security assessment framework and headless engine built for converged **Enterprise IT**, **Core Networking**, and **Industrial OT/ICS** environments. It serves both as an instant-run terminal operator tool (`go run .`) and as the decoupled core engine for cross-platform Desktop UI integrations via a real-time EventBus and Server-Sent Events (SSE) bridge.

Core capabilities include:
- **IT / Core Net / OT Convergence:** Read-only protocol fingerprinting across enterprise directories, databases, containers, L2/L3 core networking, and sensitive ICS/SCADA fieldbus controllers.
- **IT-to-OT Pivot Detection:** Automatic graph flagging of Dual-Homed Hosts, Jump/Bastion servers, and Historians acting as cross-zone Choke Points.
- **Behavioral Drift Detection:** Workspace-isolated SQLite baselines (`baseline save` / `diff`) identifying rogue hosts, newly opened or closed ports, MAC changes, and TLS certificate SHA-256 rotations.
- **What-If Blast Radius & Containment:** Dijkstra attack-path simulation (`simulate compromise` / `simulate block`) with direct firewall ACL generation (`iptables`, `nftables`, `cisco`).

---

## Architecture

```text
+-----------------------------------------------------------------------------+
|                              INTERFACE LAYER                                |
|   Interactive REPL (ergochat/readline)   |   Scriptable CLI (--json/--jsonl) |
|   REST + SSE Bridge (internal/api)       |   Desktop Application Consumers  |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                        THREAD-SAFE EVENTBUS (internal/engine/eventbus.go)   |
|  target.discovered | service.identified | graph.updated | drift.detected    |
|  scan.progress     | scope.blocked                                          |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                         FALCON CORE ENGINE (internal/engine)                |
|  ScopeGuard | Adaptive Throttler | AttackGraph & Choke Points | Simulator   |
|  FusionEngine | Drift Engine | Embedded YAML RuleEngine (rules/ embed.FS)   |
+--------------------------------------+--------------------------------------+
                                       |
                 +---------------------+---------------------+
                 v                                           v
+-----------------------------------+     +-----------------------------------+
|     PURE-GO PROBES (protocols)    |     |    STORAGE & EVIDENCE (storage)   |
|  IT: SMB, LDAP, RDP, WinRM, DBs   |     |  Workspaces (.falcon/workspaces)  |
|  Net: L2 ARP/LLDP/CDP, DNS, TLS   |     |  Pure-Go SQLite (modernc.org)     |
|  OT: Modbus, S7, OPC-UA, DNP3...  |     |  SHA-256 Evidence Manifests       |
+-----------------------------------+     +-----------------------------------+
```

---

## Capabilities Matrix

| Domain | Capabilities &amp; Protocols | Safety &amp; Output |
| :--- | :--- | :--- |
| **IT Infrastructure** | SMB2/NTLMSSP (445), LDAP/LDAPS RootDSE (389/636), RDP X.224 (3389), WinRM (5985/5986), SSH (22), HTTP/S (80/8080/443/8443), MSSQL (1433), PostgreSQL (5432), Redis (6379), Docker API (2375/2376), Kubernetes API (6443/10250) | Read-only banner/negotiation probes; zero exploitation |
| **Core Networking** | Passive/Import L2 parsing (ARP, LLDP, CDP switch/VLAN mapping), TCP Smart Traceroute, Egress Port Tester, DNS Recursion Audit (53), SNMP MIB-2 (161), Deep TLS Inspection (SANs, expiry, weak ciphers, SHA-256 fingerprint) | Pure-Go sockets; no raw pcap/CGO driver required |
| **OT / ICS** | Modbus TCP FC43 (502), Siemens S7comm COTP/0xF0 (102), BACnet/IP Who-Is (47808), EtherNet/IP ListIdentity (44818), OPC-UA Binary HEL (4840), DNP3 Link Status (20000), IEC-104 STARTDT (2404), MQTT CONNECT/CONNACK (1883/8883) | Read-only identification; auto-throttled to `ot-safe` |
| **IT-to-OT Pivots** | Automatic Attack Graph classification of Dual-Homed Hosts, Jump/Bastion Servers, and Historians bridging IT and OT zones | Flagged as high-value **Choke Points** |
| **Behavioral Drift** | Named SQLite snapshots (`baseline save`) and `diff` detecting rogue hosts, missing hosts, opened/closed ports, MAC swaps, and TLS SHA-256 changes | Emits real-time `drift.detected` events |
| **What-If Simulation** | `simulate compromise <ip>` blast radius + `simulate block <src> <dst> --port <p>` risk reduction + `export firewall` (`iptables`, `nftables`, `cisco`) | Non-mutating graph clone evaluation |
| **Evidence Integrity** | HTML, JSON, Markdown, and CSV report generation with automatic `<report>.manifest.json` SHA-256 cryptographic digest | Deterministic audit trail |

---

## OT Safety Profiles

Falcon enforces deterministic Token-Bucket rate limiting across four operational profiles (`--profile`):

| Profile | Initial Workers | Rate Limit | Timeout | Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `adaptive` (Default) | 32 | 100 req/s | 2.0s | Starts at `balanced` on IT segments; **automatically throttles per target** to `ot-safe` (4 workers, 10 req/s, 5.0s) when any OT port or YAML OT signature responds |
| `ot-safe` | 4 | 10 req/s | 5.0s | Strict low-rate pacing for fragile PLCs, RTUs, and serial gateways |
| `balanced` | 32 | 100 req/s | 2.0s | Moderate concurrency for corporate IT and modern OT DMZ routers |
| `fast` | 128 | 500 req/s | 1.0s | High-throughput assessments in isolated labs and IT data centers |

Manual overrides `--workers <n>` and `--rate <n>` are available globally.

---

## Quick Start &amp; End-to-End Workflow

Falcon ToolKit runs directly from source without `go build` or GCC:

```bash
# 1. Verify runtime health, SQLite WAL storage, embedded YAML rules, and interfaces
go run . doctor

# 2. Create and activate an isolated assessment workspace
go run . ws create plant-alpha
go run . ws use plant-alpha

# 3. Enforce hard Scope Guard boundaries before any target is queued
go run . scope include 10.10.0.0/16
go run . scope exclude 10.10.99.0/24

# 4. Register targets and perform a zero-socket dry-run verification
go run . target add 10.10.1.50 jump-historian01 jump,historian
go run . target add 10.10.10.5 plc-siemens-01 ot,siemens
go run . run audit --profile adaptive --dry-run

# 5. Execute adaptive assessment and pipe structured JSON output with jq
go run . run audit --profile adaptive --json | jq '.findings[] | {ip: .target_ip, port, service}'

# 6. Save baseline snapshot and check for behavioral drift later
go run . baseline save clean-commission
go run . diff clean-commission

# 7. Simulate compromise blast radius and test firewall containment
go run . simulate compromise 10.10.1.50
go run . simulate block 10.10.1.0/24 10.10.10.0/24 --port 502
go run . export firewall --format nftables --src 10.10.1.0/24 --dst 10.10.10.0/24 --port 502

# 8. Export signed HTML report + SHA-256 .manifest.json
go run . report html plant-alpha-report.html
```

---

## Command Reference

### Global Flags
`--json` | `--jsonl` | `--quiet` (`-q`) | `--workspace <name>` (`-w`) | `--workers <n>` | `--rate <n>`

### Core Commands

| Command | REPL Alias | Description |
| :--- | :--- | :--- |
| `ws create\|use\|list\|delete <name>` | - | Manage isolated workspaces under `.falcon/workspaces/<name>/` |
| `scope include\|exclude\|add\|list\|clear` | - | Manage hard Scope Guard inclusion/exclusion CIDR rules |
| `target add\|remove\|list\|clear` | - | Register or list target hosts/CIDRs in the active workspace |
| `run audit [--profile P] [--dry-run]` | `s` (`scan`) | Execute adaptive or profile-bounded IT/Net/OT assessment |
| `run probe --target IP --port PORT` | - | Execute a single targeted protocol handshake |
| `run net <traceroute\|egress\|dns> <target>` | - | Run pure-Go Core Networking diagnostics |
| `assess --targets T [--profile P] [-o F]` | - | Non-interactive single-command pipeline with report export |
| `baseline save <name> \| list` | - | Capture or list SQLite network snapshots |
| `diff <baseline>` | `d` | Compare live state against baseline (rogue hosts, ports, MAC, TLS) |
| `simulate compromise <ip>` | `sim` | List reachable assets, OT exposure, and shortest paths |
| `simulate block <src> <dst> [--port P]` | `sim` | Calculate risk reduction percentage from a containment rule |
| `export firewall --format <fmt>` | - | Generate `iptables`, `nftables`, or `cisco` IOS ACL containment rules |
| `show <category>` | `g` (`graph`) | Inspect `targets`, `scope`, `matrix`, `identities`, `graph`, `chokepoints`, `rules`, `stats` |
| `import <hosts\|l2> <file>` | - | Import target lists or passive ARP/LLDP/CDP neighbor tables |
| `report <html\|json\|md\|csv> [out]` | - | Export evidence report with companion SHA-256 `.manifest.json` |
| `serve [--bind ADDR]` | - | Launch headless REST + SSE EventBus API daemon |
| `doctor` / `version` | - | Pre-flight diagnostics and runtime/storage details |

---

## REST API &amp; SSE Event Streaming

Start the headless daemon bridge for Desktop Applications or external tooling:

```bash
go run . serve --bind 127.0.0.1:8080
```

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/status` | Daemon health, active workspace, target/matrix counts, SSE subscriber count |
| `GET` | `/api/v1/events` | Real-time **Server-Sent Events (SSE)** stream hooked directly into `EventBus` |
| `GET` / `POST` | `/api/v1/targets` | List targets or register a scope-checked target |
| `GET` | `/api/v1/matrix` | List discovered open ports, banners, and TLS SHA-256 fingerprints |
| `GET` | `/api/v1/graph` | Return Attack Graph nodes, edges, and IT-to-OT Choke Points |
| `GET` | `/api/v1/graph/path?source=X&amp;target=Y` | Calculate Dijkstra shortest attack path between two nodes |
| `POST` | `/api/v1/simulate` | Run `compromise` or `block` What-If simulation (`{"mode": ...}`) |
| `GET` | `/api/v1/diff?baseline=<name>` | List baselines or return Behavioral Drift report against `<name>` |
| `GET` / `POST` | `/api/v1/scope` | List or append Scope Guard CIDR boundaries |
| `GET` / `POST` | `/api/v1/workspaces` | List, create, switch (`use`), or delete isolated workspaces |

---

## Custom YAML Rules

Signature rules live under `rules/it/`, `rules/net/`, and `rules/ot/` and are compiled into the binary via `go:embed` (`rules/embed.go`). Any rule placed under `rules/ot/` automatically triggers `ot-safe` adaptive throttling when matched.

Example (`rules/ot/modbus.yaml`):

```yaml
id: ot-modbus-tcp
name: Modbus TCP Industrial Controller
category: ot
severity: high
protocol: Modbus-TCP
ports:
  - 502
proto: tcp
is_ot: true
match_banners:
  - modbus
  - schneider
  - modicon
  - unit id
description: Unauthenticated Modbus TCP service exposing PLC coils and holding registers.
remediation: Isolate behind an industrial firewall and permit access only from authorized SCADA/HMI peers.
```

---

## Development &amp; Testing

```bash
# Run full unit test suite
go test ./...

# Run with Go race detector (on hosts with CGO/GCC toolchain available)
go test -race ./...

# Static analysis
go vet ./...

# Override workspace SQLite path for custom automation
FALCON_DB=/tmp/custom-falcon.db go run . doctor
```

---

## Legal Disclaimer &amp; License

Falcon ToolKit is intended strictly for authorized security assessments, network segmentation validation, and defensive infrastructure auditing. Operators are solely responsible for obtaining written authorization and enforcing Scope Guard rules prior to executing active probes.

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for full terms.
