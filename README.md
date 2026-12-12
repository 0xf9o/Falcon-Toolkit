<div align="center">

  <h1>FALCON TOOLKIT</h1>
  <p><strong>Converged IT, Core Network &amp; Industrial OT/ICS Assessment Engine</strong></p>
  <p>Zero-CGO · Instant <code>go run .</code> Execution · Adaptive OT Throttling · Real-Time SSE Engine Bridge</p>

  <p>
    <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Release-v4.0.0-00D2FF?style=flat-square" alt="Release v4.0.0" /></a>
    <a href="https://golang.org"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.22+" /></a>
    <a href="#"><img src="https://img.shields.io/badge/CGO-Disabled-10B981?style=flat-square" alt="CGO Disabled" /></a>
    <a href="#"><img src="https://img.shields.io/badge/Storage-Pure--Go_SQLite-38BDF8?style=flat-square" alt="Pure-Go SQLite" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-6366F1?style=flat-square" alt="Apache 2.0 License" /></a>
  </p>

  <p>
    <a href="#why-falcon">Why Falcon</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#safety--adaptive-throttling">Safety Profiles</a> ·
    <a href="#capabilities-matrix">Capabilities</a> ·
    <a href="#reference-guides">Reference</a> ·
    <a href="#development">Development</a>
  </p>

</div>

---

<table>
  <tr>
    <td width="33%" valign="top">
      <strong>Converged Discovery</strong><br />
      Pure-Go read-only fingerprinting across Enterprise IT, L2/L3 Core Net, and sensitive OT/ICS fieldbus protocols with zero external drivers.
    </td>
    <td width="33%" valign="top">
      <strong>OT-First Protection</strong><br />
      Hard CIDR Scope Guard, zero-socket <code>--dry-run</code> simulation, and per-target adaptive throttling down to <code>ot-safe</code> on PLC/RTU detection.
    </td>
    <td width="33%" valign="top">
      <strong>Desktop-Ready Core</strong><br />
      Decoupled <code>internal/engine</code> backed by a thread-safe <code>EventBus</code>, isolated SQLite workspaces, and live SSE streaming.
    </td>
  </tr>
</table>

<div align="center">
  <img src="assets/demo.gif" alt="Falcon ToolKit v4.0.0 Terminal Demo" width="92%" />
  <br />
  <sub>Terminal recording script available at <a href="assets/demo.tape"><code>assets/demo.tape</code></a> (render with Charm <code>vhs</code>).</sub>
</div>

---

## Why Falcon

Modern industrial environments are no longer air-gapped. Attackers traverse corporate IT endpoints, jump servers, and dual-homed historians to reach Purdue Level 1/2 controllers. Traditional IT scanners overwhelm fragile PLCs, while standalone scripts lack persistent topology, drift tracking, or verifiable audit trails.

**Falcon ToolKit v4.0.0** unifies discovery, attack-path modeling, behavioral drift detection, and containment simulation into a single pure-Go codebase:

- **Instant Execution (`go run .`):** Compiles and runs directly from source on Windows, Linux, and macOS without GCC, MinGW, or CGO.
- **IT-to-OT Choke Point Detection:** Automatically flags Dual-Homed Hosts, Jump/Bastion servers, and Historians bridging IT and OT zones inside the Attack Graph.
- **Behavioral Drift (`baseline` + `diff`):** Snapshots network state into isolated SQLite workspaces to surface rogue hosts, newly opened/closed ports, MAC swaps, and TLS SHA-256 certificate rotations.
- **What-If Blast Radius (`simulate` + `export firewall`):** Evaluates compromise reachability and firewall containment risk reduction before touching production rules, then exports `iptables`, `nftables`, or `cisco` IOS ACLs.
- **Cryptographic Audit Integrity:** Every exported HTML, JSON, Markdown, or CSV report generates a companion `<report>.manifest.json` containing its SHA-256 digest, active scope CIDRs, and UTC timestamp.

---

## Architecture

```mermaid
flowchart LR
    subgraph UI["Interface & Integration Layer"]
        REPL["Interactive REPL<br/>ergochat/readline + lipgloss"]
        CLI["Scriptable CLI<br/>--json / --jsonl / --quiet"]
        API["REST + SSE Bridge<br/>GET /api/v1/events"]
        DESK["Cross-Platform<br/>Desktop App"]
        API --- DESK
    end

    BUS["Thread-Safe EventBus (internal/engine/eventbus.go)<br/>target.discovered | service.identified | graph.updated | drift.detected | scan.progress | scope.blocked"]

    subgraph CORE["Decoupled Core Engine (internal/engine)"]
        SCOPE["Hard Scope Guard"]
        ADAPT["Adaptive Throttler<br/>Token-Bucket Pool"]
        GRAPH["Attack Graph &<br/>Choke Point Detector"]
        SIM["Blast-Radius<br/>What-If Simulator"]
        DRIFT["Behavioral Drift &<br/>Identity Fusion"]
        RULES["Embedded YAML<br/>RuleEngine (embed.FS)"]
    end

    subgraph DATA["Pure-Go Probes & Persistence"]
        PROBES["internal/protocols<br/>IT | Core Net | OT/ICS"]
        STORE["internal/storage<br/>Workspaces + WAL SQLite"]
        REPORT["internal/report<br/>SHA-256 Evidence Manifests"]
    end

    REPL --> BUS
    CLI --> BUS
    API --> BUS
    BUS --> CORE
    CORE --> PROBES
    CORE --> STORE
    CORE --> REPORT
```

---

## Quick Start

Verify your environment, isolate a workspace, enforce Scope Guard boundaries, and run a zero-socket dry-run in under 30 seconds:

```bash
# 1. Pre-flight check: SQLite WAL, embedded YAML rules, scope, and interfaces
go run . doctor

# 2. Create and activate an isolated workspace (.falcon/workspaces/plant-alpha/)
go run . ws create plant-alpha
go run . ws use plant-alpha

# 3. Enforce hard Scope Guard boundaries before any target is queued
go run . scope include 10.10.0.0/16
go run . scope exclude 10.10.99.0/24

# 4. Register targets and validate plan with zero network packets sent
go run . target add 10.10.1.50 jump-historian01 jump,historian
go run . target add 10.10.10.5 plc-siemens-01 ot,siemens
go run . run audit --profile adaptive --dry-run
```

> [!IMPORTANT]
> **Hard Scope Enforcement:** Every socket allocation in `internal/engine` passes through `ScopeGuard.CheckAllowed`. Targets matching an `exclude` rule or falling outside `include` CIDRs are dropped immediately and emit a `scope.blocked` event.

### End-to-End Assessment Workflow

```bash
# Execute adaptive IT+OT audit and pipe structured JSON into jq
go run . run audit --profile adaptive --json | jq '.findings[] | {ip: .target_ip, port, service}'

# Capture a clean baseline and detect behavioral drift later
go run . baseline save commission-v1
go run . diff commission-v1

# Evaluate IT-to-OT Choke Points and compromise blast radius
go run . show chokepoints
go run . simulate compromise 10.10.1.50

# Simulate blocking Modbus TCP between IT and OT, then export nftables rules
go run . simulate block 10.10.1.0/24 10.10.10.0/24 --port 502
go run . export firewall --format nftables --src 10.10.1.0/24 --dst 10.10.10.0/24 --port 502

# Generate standalone HTML dashboard + SHA-256 .manifest.json
go run . report html plant-alpha-report.html
```

---

## Safety & Adaptive Throttling

Sensitive industrial controllers can fault or drop fieldbus cycles under bursty scans. Falcon enforces deterministic **Token-Bucket rate limiting** across four profiles (`--profile`):

| Profile | Workers | Rate Limit | Timeout | Intended Environment |
| :--- | :---: | :---: | :---: | :--- |
| `adaptive` *(Default)* | `32 -> 4` | `100 -> 10 req/s` | `2.0s -> 5.0s` | Mixed IT/OT networks; starts balanced and **auto-throttles per target** to `ot-safe` on any OT port or YAML OT signature response |
| `ot-safe` | `4` | `10 req/s` | `5.0s` | Direct production OT/ICS cells, fragile PLCs, RTUs, and serial-to-Ethernet gateways |
| `balanced` | `32` | `100 req/s` | `2.0s` | Corporate IT segments, DMZ firewalls, and modern industrial boundary routers |
| `fast` | `128` | `500 req/s` | `1.0s` | Isolated test labs and high-capacity enterprise infrastructure |

Override concurrency or pacing globally at any time with `--workers <n>` and `--rate <n>`.

---

## Capabilities Matrix

| Layer | Protocols &amp; Mechanisms | Safety &amp; Telemetry Extracted |
| :--- | :--- | :--- |
| **OT / ICS** | Modbus TCP FC43 (`502`), Siemens S7comm COTP/0xF0 (`102`), BACnet/IP Who-Is (`47808`), EtherNet/IP ListIdentity (`44818`), OPC-UA Binary HEL (`4840`), DNP3 Link Status (`20000`), IEC-104 STARTDT (`2404`), MQTT CONNECT (`1883`/`8883`) | Strictly read-only identification handshakes; automatically engages `ot-safe` throttling |
| **IT Infrastructure** | SMB2/NTLMSSP (`445`), LDAP/LDAPS RootDSE (`389`/`636`), RDP X.224 (`3389`), WinRM (`5985`/`5986`), SSH (`22`), HTTP/S (`80`/`8080`/`443`/`8443`), MSSQL (`1433`), PostgreSQL (`5432`), Redis (`6379`), Docker API (`2375`/`2376`), Kubernetes API (`6443`/`10250`) | Extracts domains, OS builds, NLA status, auth posture, and service banners |
| **Core Networking** | Passive/Import L2 parsing (`ARP`, `LLDP`, `CDP`), TCP Smart Traceroute, Egress Port Tester, DNS Recursion Audit (`53`), SNMP MIB-2 (`161`), Deep TLS Inspection | Maps switch ports and VLANs, flags weak TLS ciphers/expired certs, computes cert SHA-256 |
| **Pivot &amp; Graph** | Dijkstra shortest-path modeling + automated IT-to-OT Choke Point classification | Surfaces Dual-Homed Hosts, Jump/Bastion servers, and Historians bridging zones |
| **Drift &amp; Simulation** | SQLite snapshots (`baseline save` / `diff`), non-mutating graph clone simulations, ACL exporter | Detects rogue hosts, port changes, MAC swaps, TLS rotations; exports `iptables`/`nftables`/`cisco` |
| **Evidence** | HTML, JSON, Markdown, and CSV exporters | Auto-generates companion `<report>.manifest.json` with SHA-256 hash and scope metadata |

---

## Reference Guides

<details>
<summary><strong>1. Complete CLI &amp; Interactive REPL Command Reference</strong></summary>

<br />

**Global Flags** (supported across CLI and REPL invocations):
`--json` · `--jsonl` · `--quiet` (`-q`) · `--workspace <name>` (`-w`) · `--workers <n>` · `--rate <n>`

**REPL Short Aliases:**
`s` -> `scan` (`run audit`) · `g` -> `graph` (`show graph`) · `d` -> `diff` · `sim` -> `simulate`

| Command | Arguments | Description |
| :--- | :--- | :--- |
| `ws` | `create \| use \| list \| delete <name>` | Isolate SQLite DBs, scope rules, and baselines under `.falcon/workspaces/<name>/` |
| `scope` | `include \| exclude \| add \| remove \| list \| clear` | Manage hard Scope Guard CIDR/IP boundaries |
| `target` | `add \| remove \| list \| clear <ip/cidr>` | Register individual hosts or expand CIDRs into the active workspace |
| `run audit` / `scan` | `[--profile P] [--dry-run] [--target IP]` | Execute scope-guarded adaptive/ot-safe/balanced/fast assessment |
| `run probe` | `--target IP --port PORT` | Execute a single targeted protocol handshake |
| `run net` | `<traceroute \| egress \| dns> <target> [--port P]` | Run pure-Go Core Networking diagnostics |
| `assess` | `--targets T [--profile P] [--dry-run] [-o FILE]` | Single-command pipeline with optional report export |
| `baseline` | `save <name> \| list` | Store or list named SQLite snapshots for drift comparison |
| `diff` | `<baseline>` | Detect rogue/missing hosts, opened/closed ports, MAC and TLS cert changes |
| `simulate` | `compromise <ip>` | Compute reachable assets, critical OT exposure, and shortest attack paths |
| `simulate` | `block <src-cidr> <dst-cidr> [--port P] [--proto tcp\|udp]` | Calculate risk reduction percentage from a simulated firewall filter |
| `export firewall` | `--format <iptables\|nftables\|cisco> [--src --dst --port --out]` | Generate ready-to-apply containment rules |
| `show` | `targets \| scope \| matrix \| identities \| graph \| chokepoints \| rules \| stats` | Render styled tables or JSON/JSONL telemetry |
| `import` | `<hosts \| l2> <filepath>` | Import target lists or passive ARP/LLDP/CDP neighbor dumps |
| `report` | `<html \| json \| md \| csv> [out]` | Export assessment report with companion SHA-256 `.manifest.json` |
| `serve` | `[--bind ADDR] [--port PORT]` | Launch headless REST + SSE streaming daemon |
| `doctor` / `version` | - | Run pre-flight health checks or display runtime/SQLite metadata |

</details>

<details>
<summary><strong>2. Headless REST API &amp; Real-Time SSE Streaming</strong></summary>

<br />

Launch the API bridge for Desktop UI integration or automation pipelines:

```bash
go run . serve --bind 127.0.0.1:8080
```

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/status` | Daemon health, active workspace, target/matrix counts, SSE subscriber count |
| `GET` | `/api/v1/events` | Real-time **Server-Sent Events (SSE)** stream wired directly to `EventBus` |
| `GET` / `POST` | `/api/v1/targets` | List targets or register a scope-validated target |
| `GET` | `/api/v1/matrix` | List discovered open services, banners, and TLS SHA-256 fingerprints |
| `GET` | `/api/v1/graph` | Return Attack Graph nodes, edges, and flagged IT-to-OT Choke Points |
| `GET` | `/api/v1/graph/path?source=X&amp;target=Y` | Compute Dijkstra shortest attack path between two nodes |
| `POST` | `/api/v1/simulate` | Execute `compromise` or `block` What-If simulations |
| `GET` | `/api/v1/diff?baseline=<name>` | List baselines or return Behavioral Drift report against `<name>` |
| `GET` / `POST` | `/api/v1/scope` | Inspect or add Scope Guard rules |
| `GET` / `POST` | `/api/v1/workspaces` | List, create, switch (`use`), or delete isolated workspaces |

Example SSE stream output:

```text
event: service.identified
data: {"id":"evt-4","type":"service.identified","timestamp":"2026-12-12T10:15:02Z","workspace":"plant-alpha","target":"10.10.10.5","message":"10.10.10.5:502 [Modbus-TCP] Vendor: Schneider | Product: Modicon","data":{"is_ot":true,"port":502,"proto":"tcp","service":"Modbus-TCP"}}
```

</details>

<details>
<summary><strong>3. Embedded YAML Signature Engine (rules/ + embed.FS)</strong></summary>

<br />

Signature definitions are organized under `rules/it/`, `rules/net/`, and `rules/ot/` and compiled into the binary via `rules/embed.go`. Any rule in `rules/ot/` or carrying `is_ot: true` automatically engages `ot-safe` throttling upon match.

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

</details>

<details>
<summary><strong>4. Repository Layout</strong></summary>

<br />

```text
Falcon-Toolkit/
├── main.go                     # Zero-build CLI & REPL entrypoint
├── go.mod                      # Pure-Go dependencies (modernc.org/sqlite, lipgloss, yaml.v3)
├── CHANGELOG.md                # Release history
├── CONTRIBUTING.md             # Engineering & zero-CGO contribution guidelines
├── assets/
│   └── demo.tape               # VHS terminal demo recording script
├── rules/                      # Embedded YAML signatures (go:embed)
│   ├── embed.go
│   ├── it/                     # SMB, remote admin, databases & containers
│   ├── net/                    # TLS posture, DNS/SNMP
│   └── ot/                     # Modbus, S7comm, OPC-UA, DNP3, IEC-104, BACnet, ENIP, MQTT
└── internal/
    ├── api/                    # REST v1 + SSE streaming EventBus bridge
    ├── engine/                 # Decoupled core: EventBus, ScopeGuard, Adaptive, Graph, Drift, Simulator, Rules
    ├── protocols/              # Pure-Go read-only IT, Core Net, L2, and OT/ICS probes
    ├── repl/                   # Interactive readline shell, aliases, global flags, completer
    ├── report/                 # HTML, JSON, Markdown, CSV exporters + SHA-256 manifests
    ├── storage/                # Pure-Go SQLite (WAL + Foreign Keys) & WorkspaceManager
    └── ui/                     # Lipgloss terminal theme, banner, and tables (zero emojis)
```

</details>

---

## Development

```bash
# Static analysis
go vet ./...

# Run full unit test suite (pure Go, zero CGO)
go test ./...

# Run with Go race detector (on hosts with CGO/GCC toolchain installed)
go test -race ./...

# Override workspace SQLite path for custom automation
FALCON_DB=/tmp/custom-falcon.db go run . doctor
```

---

## Disclaimer &amp; License

> [!WARNING]
> **Authorized Use Only:** Falcon ToolKit is built strictly for authorized security assessments, network segmentation verification, and defensive OT/IT auditing. Operators are solely responsible for obtaining written authorization and configuring Scope Guard rules before executing active probes.

Contributions are welcome via [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
