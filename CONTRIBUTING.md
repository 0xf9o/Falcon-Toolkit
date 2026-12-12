# Contributing to Falcon ToolKit

Thank you for contributing to **Falcon ToolKit**. Because Falcon serves as both an instant-run CLI (`go run .`) and the permanent core engine for a cross-platform Desktop Application, all contributions must adhere to the architectural and safety standards below.

---

## Core Engineering Rules

1. **Pure Go Only (Zero CGO):**
   - Do not introduce any C/CGO dependencies or external binary wrappers.
   - All SQLite persistence must continue using pure-Go `modernc.org/sqlite`.
   - Changes must compile and execute cleanly via `go run .` on Windows, Linux, and macOS without GCC or MinGW.

2. **Strict Engine / UI Decoupling:**
   - Packages inside `internal/engine/` and `internal/protocols/` must **never** write directly to `os.Stdout` or `os.Stderr` (no `fmt.Print*`).
   - Return structured Go types and publish real-time updates through `engine.EventBus`.

3. **Zero-Emoji UI Policy:**
   - Do not include emojis anywhere in Go source code, terminal output, logs, reports, tests, or documentation.
   - Use clean ASCII status indicators only: `[+]`, `[-]`, `[!]`, `[*]`.

4. **Read-Only Safety for OT/ICS Probes:**
   - All protocol probes under `internal/protocols/` must be strictly read-only identification handshakes. Do not add exploit payloads, write/coil-mutation commands, or credential brute-forcing.
   - Ensure `ScopeGuard.CheckAllowed` is enforced before opening any network socket.

---

## Adding Custom YAML Signature Rules

Signature rules are stored under `rules/` and embedded into the binary via `rules/embed.go`:

- `rules/it/` - Enterprise IT infrastructure services
- `rules/net/` - Core networking, TLS, DNS, and L2/L3 posture rules
- `rules/ot/` - Industrial OT/ICS protocols (any rule in `rules/ot/` or with `is_ot: true` automatically engages `ot-safe` adaptive throttling)

Rule schema example:

```yaml
id: ot-custom-protocol
name: Custom Industrial Service
category: ot
severity: high
protocol: CustomICS
ports:
  - 1911
proto: tcp
is_ot: true
match_banners:
  - niagara
  - fox
description: Exposed building automation protocol listener.
remediation: Restrict access to authorized engineering workstations via industrial firewall ACLs.
```

---

## Verification Before Submitting a PR

Run static analysis, tests, and CLI health checks from the repository root:

```bash
go vet ./...
go test ./...
go test -race ./...   # On environments with CGO/GCC toolchain installed
go run . doctor
go run . version
```
