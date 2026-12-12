package repl

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/falcon-toolkit/falcon/internal/api"
	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/protocols"
	"github.com/falcon-toolkit/falcon/internal/report"
	"github.com/falcon-toolkit/falcon/internal/storage"
	"github.com/falcon-toolkit/falcon/internal/ui"
)

// ExecFlags holds global scriptable CLI/REPL flags parsed on each invocation.
type ExecFlags struct {
	JSON      bool
	JSONL     bool
	Quiet     bool
	Workspace string
	Workers   int
	Rate      float64
}

// Registry manages and executes REPL/CLI commands.
type Registry struct {
	wm            *storage.WorkspaceManager
	db            *storage.DB
	guard         *engine.ScopeGuard
	graph         *engine.AttackGraph
	fusion        *engine.FusionEngine
	rules         *engine.RuleEngine
	bus           *engine.EventBus
	workspaceName string
	interactive   bool
}

// NewRegistry initializes the command registry with decoupled engine components.
func NewRegistry(wm *storage.WorkspaceManager, db *storage.DB, guard *engine.ScopeGuard, graph *engine.AttackGraph, fusion *engine.FusionEngine, rules *engine.RuleEngine, bus *engine.EventBus) *Registry {
	wsName := "default"
	if wm != nil {
		wsName = wm.Active()
	}
	return &Registry{
		wm:            wm,
		db:            db,
		guard:         guard,
		graph:         graph,
		fusion:        fusion,
		rules:         rules,
		bus:           bus,
		workspaceName: wsName,
	}
}

// SetInteractive marks whether commands are running inside the interactive REPL loop.
func (reg *Registry) SetInteractive(v bool) {
	reg.interactive = v
}

// ActiveDB returns the active SQLite handle (reflecting any workspace switch).
func (reg *Registry) ActiveDB() *storage.DB {
	return reg.db
}

// ActiveWorkspace returns the active workspace name.
func (reg *Registry) ActiveWorkspace() string {
	return reg.workspaceName
}

// Execute parses global flags, resolves aliases, and dispatches a command line.
func (reg *Registry) Execute(line string) error {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}

	tokens := splitArgs(line)
	flags, rest, err := parseGlobalFlags(tokens)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return nil
	}

	if flags.Workspace != "" && flags.Workspace != reg.workspaceName {
		if err := reg.switchWorkspace(flags.Workspace, false); err != nil {
			return err
		}
	}

	cmd := resolveAlias(strings.ToLower(rest[0]))
	args := rest[1:]

	switch cmd {
	case "help":
		return reg.cmdHelp(args)
	case "version":
		return reg.cmdVersion(flags)
	case "doctor":
		return reg.cmdDoctor(flags)
	case "ws", "workspace":
		return reg.cmdWorkspace(args, flags)
	case "scope":
		return reg.cmdScope(args, flags)
	case "target":
		return reg.cmdTarget(args, flags)
	case "scan":
		return reg.cmdRun(append([]string{"audit"}, args...), flags)
	case "run":
		return reg.cmdRun(args, flags)
	case "assess":
		return reg.cmdAssess(args, flags)
	case "show":
		return reg.cmdShow(args, flags)
	case "graph":
		return reg.cmdShow(append([]string{"graph"}, args...), flags)
	case "baseline":
		return reg.cmdBaseline(args, flags)
	case "diff":
		return reg.cmdDiff(args, flags)
	case "simulate":
		return reg.cmdSimulate(args, flags)
	case "export":
		return reg.cmdExport(args, flags)
	case "import":
		return reg.cmdImport(args, flags)
	case "report":
		return reg.cmdReport(args, flags)
	case "serve":
		return reg.cmdServe(args, flags)
	case "clear":
		if !flags.Quiet && !flags.JSON && !flags.JSONL {
			fmt.Print("\033[H\033[2J")
			fmt.Println(ui.RenderBanner())
		}
		return nil
	case "exit", "quit":
		if !flags.Quiet && !flags.JSON && !flags.JSONL {
			fmt.Println(ui.MutedStyle.Render("Shutting down Falcon ToolKit session. Farewell."))
		}
		os.Exit(0)
		return nil
	default:
		return fmt.Errorf("unknown command '%s'. Type 'help' for available commands", cmd)
	}
}

func resolveAlias(cmd string) string {
	switch cmd {
	case "s":
		return "scan"
	case "g":
		return "graph"
	case "d":
		return "diff"
	case "sim":
		return "simulate"
	default:
		return cmd
	}
}

func parseGlobalFlags(tokens []string) (ExecFlags, []string, error) {
	var flags ExecFlags
	var remaining []string

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == "--json":
			flags.JSON = true
		case tok == "--jsonl":
			flags.JSONL = true
		case tok == "--quiet" || tok == "-q":
			flags.Quiet = true
		case tok == "--workspace" || tok == "-w":
			if i+1 >= len(tokens) {
				return flags, nil, fmt.Errorf("%s requires a workspace name", tok)
			}
			flags.Workspace = tokens[i+1]
			i++
		case strings.HasPrefix(tok, "--workspace="):
			flags.Workspace = strings.TrimPrefix(tok, "--workspace=")
		case tok == "--workers":
			if i+1 >= len(tokens) {
				return flags, nil, fmt.Errorf("--workers requires an integer")
			}
			w, err := strconv.Atoi(tokens[i+1])
			if err != nil || w <= 0 {
				return flags, nil, fmt.Errorf("invalid --workers value %q", tokens[i+1])
			}
			flags.Workers = w
			i++
		case strings.HasPrefix(tok, "--workers="):
			w, err := strconv.Atoi(strings.TrimPrefix(tok, "--workers="))
			if err != nil || w <= 0 {
				return flags, nil, fmt.Errorf("invalid --workers value")
			}
			flags.Workers = w
		case tok == "--rate":
			if i+1 >= len(tokens) {
				return flags, nil, fmt.Errorf("--rate requires a numeric value")
			}
			r, err := strconv.ParseFloat(tokens[i+1], 64)
			if err != nil || r <= 0 {
				return flags, nil, fmt.Errorf("invalid --rate value %q", tokens[i+1])
			}
			flags.Rate = r
			i++
		case strings.HasPrefix(tok, "--rate="):
			r, err := strconv.ParseFloat(strings.TrimPrefix(tok, "--rate="), 64)
			if err != nil || r <= 0 {
				return flags, nil, fmt.Errorf("invalid --rate value")
			}
			flags.Rate = r
		default:
			remaining = append(remaining, tok)
		}
	}
	return flags, remaining, nil
}

func (reg *Registry) switchWorkspace(name string, createIfMissing bool) error {
	if reg.wm == nil {
		return fmt.Errorf("workspace manager is not initialized")
	}
	var info *storage.WorkspaceInfo
	var newDB *storage.DB
	var err error
	if createIfMissing {
		info, newDB, err = reg.wm.OpenOrCreate(name)
	} else {
		info, newDB, err = reg.wm.Use(name)
	}
	if err != nil {
		return err
	}
	if reg.db != nil {
		_ = reg.db.Close()
	}
	reg.db = newDB
	reg.workspaceName = info.Name
	_ = reg.guard.LoadFromDB(newDB)
	reg.fusion.Reload(newDB)
	_ = reg.graph.BuildFromStorage(newDB)
	return nil
}

func (reg *Registry) printStructured(flags ExecFlags, payload interface{}) bool {
	if flags.JSONL {
		val := reflect.ValueOf(payload)
		if val.Kind() == reflect.Slice {
			for i := 0; i < val.Len(); i++ {
				b, _ := json.Marshal(val.Index(i).Interface())
				fmt.Println(string(b))
			}
			return true
		}
		b, _ := json.Marshal(payload)
		fmt.Println(string(b))
		return true
	}
	if flags.JSON {
		b, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Println(string(b))
		return true
	}
	return false
}

func (reg *Registry) cmdVersion(flags ExecFlags) error {
	info := map[string]string{
		"version":        "v4.0.0",
		"go_runtime":     runtime.Version(),
		"os_arch":        fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		"storage_engine": "Pure-Go SQLite / Zero-CGO (modernc.org/sqlite)",
		"workspace":      reg.workspaceName,
	}
	if reg.printStructured(flags, info) {
		return nil
	}

	fmt.Println(ui.RenderSectionTitle("Falcon ToolKit - System Version"))
	fmt.Printf("  - Version:        %s\n", ui.Badge("v4.0.0", ui.ColorAccent, ui.ColorWhite))
	fmt.Printf("  - Workspace:      %s\n", reg.workspaceName)
	fmt.Printf("  - Go Runtime:     %s\n", runtime.Version())
	fmt.Printf("  - Architecture:   %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  - Storage Engine: %s\n", ui.Badge("Pure-Go SQLite / Zero-CGO (modernc.org/sqlite)", ui.ColorTeal, ui.ColorDark))
	fmt.Println()
	return nil
}

func (reg *Registry) cmdDoctor(flags ExecFlags) error {
	var checks []ui.DoctorCheck

	// 1. SQLite Database connectivity & schema
	if err := reg.db.Ping(); err != nil {
		checks = append(checks, ui.DoctorCheck{
			Component: "SQLite Database",
			Status:    "FAIL",
			Details:   fmt.Sprintf("Connection failed: %v", err),
		})
	} else {
		checks = append(checks, ui.DoctorCheck{
			Component: "SQLite Database",
			Status:    "PASS",
			Details:   fmt.Sprintf("Connected (WAL mode, pure-Go): %s", reg.db.Path()),
		})
	}

	// 2. Storage integrity check
	if err := reg.db.CheckIntegrity(); err != nil {
		checks = append(checks, ui.DoctorCheck{
			Component: "Database Integrity",
			Status:    "WARN",
			Details:   fmt.Sprintf("Integrity check warning: %v", err),
		})
	} else {
		checks = append(checks, ui.DoctorCheck{
			Component: "Database Integrity",
			Status:    "PASS",
			Details:   "PRAGMA integrity_check verified ok",
		})
	}

	// 3. Scope Guard Status
	inc, exc := reg.guard.Summary()
	if inc == 0 {
		checks = append(checks, ui.DoctorCheck{
			Component: "Scope Guard Boundaries",
			Status:    "WARN",
			Details:   "No inclusion CIDRs configured (Permissive mode active)",
		})
	} else {
		checks = append(checks, ui.DoctorCheck{
			Component: "Scope Guard Boundaries",
			Status:    "PASS",
			Details:   fmt.Sprintf("Active boundaries enforced: +%d includes / -%d excludes", inc, exc),
		})
	}

	// 4. Embedded YAML Rules Engine
	ruleCount := 0
	if reg.rules != nil {
		ruleCount = len(reg.rules.Rules())
	}
	if ruleCount == 0 {
		checks = append(checks, ui.DoctorCheck{
			Component: "YAML Signature Rules",
			Status:    "WARN",
			Details:   "No embedded YAML signature rules loaded",
		})
	} else {
		checks = append(checks, ui.DoctorCheck{
			Component: "YAML Signature Rules",
			Status:    "PASS",
			Details:   fmt.Sprintf("%d embedded IT/Net/OT rules verified", ruleCount),
		})
	}

	// 5. Filesystem permissions
	tmpFile, err := os.CreateTemp("", "falcon-doctor-*")
	if err != nil {
		checks = append(checks, ui.DoctorCheck{
			Component: "Filesystem Write Access",
			Status:    "FAIL",
			Details:   fmt.Sprintf("Failed to write to temp directory: %v", err),
		})
	} else {
		_ = tmpFile.Close()
		_ = os.Remove(tmpFile.Name())
		checks = append(checks, ui.DoctorCheck{
			Component: "Filesystem Write Access",
			Status:    "PASS",
			Details:   "Read/write access verified for workspaces and reports",
		})
	}

	// 6. Network Interfaces
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		checks = append(checks, ui.DoctorCheck{
			Component: "Network Interfaces",
			Status:    "WARN",
			Details:   "No local network interfaces detected",
		})
	} else {
		activeCount := 0
		for _, iface := range ifaces {
			if (iface.Flags & net.FlagUp) != 0 {
				activeCount++
			}
		}
		checks = append(checks, ui.DoctorCheck{
			Component: "Network Interfaces",
			Status:    "PASS",
			Details:   fmt.Sprintf("%d interfaces available (%d UP)", len(ifaces), activeCount),
		})
	}

	if reg.printStructured(flags, checks) {
		return nil
	}

	fmt.Println(ui.RenderSectionTitle("Falcon ToolKit - Pre-Flight Diagnostics"))
	fmt.Print(ui.RenderDoctorTable(checks))
	return nil
}

func (reg *Registry) cmdHelp(args []string) error {
	fmt.Println(ui.RenderSectionTitle("Falcon ToolKit - Command Reference"))

	commands := []struct {
		Cmd  string
		Args string
		Desc string
	}{
		{"version", "", "Display Falcon version, runtime, OS/Arch, and storage engine"},
		{"doctor", "", "Run pre-flight diagnostics on SQLite, scope, rules, and network"},
		{"ws", "create|use|list|delete <name>", "Manage isolated workspaces under .falcon/workspaces/"},
		{"scope", "include|exclude|add|list|clear", "Configure hard Scope Guard CIDR boundaries"},
		{"target", "add|remove|list|clear <ip/cidr>", "Register targets or expand CIDRs into active workspace"},
		{"run", "audit|scan [--profile P] [--dry-run]", "Run adaptive/ot-safe/balanced/fast IT+OT assessment"},
		{"run", "probe --target IP --port PORT", "Run single targeted protocol handshake"},
		{"run", "net <traceroute|egress|dns>", "Execute pure-Go Core Net diagnostics"},
		{"assess", "--targets T [--profile P] [-o F]", "Non-interactive CLI assessment pipeline with export"},
		{"baseline", "save <name> | list", "Save or list named network state snapshots in SQLite"},
		{"diff", "<baseline> (alias: d)", "Detect rogue hosts, port, MAC, and TLS cert drift"},
		{"simulate", "compromise <ip> (alias: sim)", "Calculate blast radius and shortest paths to OT assets"},
		{"simulate", "block <src> <dst> --port P", "Simulate firewall containment & risk reduction"},
		{"export", "firewall --format iptables|nftables|cisco", "Generate containment firewall ACL rules"},
		{"show", "targets|scope|matrix|identities|chokepoints|rules|stats", "Inspect stored findings, pivots, and YAML rules"},
		{"graph", "[--source X --target Y] (alias: g)", "Inspect Attack Graph or compute Dijkstra shortest path"},
		{"import", "hosts|l2 <file>", "Import host lists or ARP/LLDP/CDP L2 neighbor data"},
		{"report", "html|json|md|csv [out]", "Export report with companion SHA-256 .manifest.json"},
		{"serve", "[--bind ADDR]", "Launch headless REST + SSE EventBus API daemon"},
		{"clear", "", "Clear terminal screen and redraw Falcon banner"},
		{"exit", "", "Safely terminate interactive session"},
	}

	for _, c := range commands {
		fmt.Println(ui.RenderHelpCommand(c.Cmd, c.Args, c.Desc))
	}
	fmt.Println(ui.MutedStyle.Render("  Global flags: --json | --jsonl | --quiet | --workspace <name> | --workers <n> | --rate <n>"))
	fmt.Println(ui.MutedStyle.Render("  REPL aliases: s -> scan | g -> graph | d -> diff | sim -> simulate\n"))
	return nil
}

func (reg *Registry) cmdWorkspace(args []string, flags ExecFlags) error {
	if reg.wm == nil {
		return fmt.Errorf("workspace manager is not initialized")
	}
	if len(args) == 0 {
		args = []string{"list"}
	}

	action := strings.ToLower(args[0])
	switch action {
	case "list", "ls":
		list, err := reg.wm.List()
		if err != nil {
			return err
		}
		if reg.printStructured(flags, list) {
			return nil
		}
		fmt.Print(ui.RenderWorkspacesTable(list))

	case "create", "new":
		if len(args) < 2 {
			return fmt.Errorf("usage: ws create <name>")
		}
		info, err := reg.wm.Create(args[1])
		if err != nil {
			return err
		}
		if reg.printStructured(flags, info) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Workspace created: %s (%s)", info.Name, info.DBPath)))
		}

	case "use", "switch":
		if len(args) < 2 {
			return fmt.Errorf("usage: ws use <name>")
		}
		if err := reg.switchWorkspace(args[1], false); err != nil {
			return err
		}
		out := map[string]string{"workspace": reg.workspaceName, "db_path": reg.db.Path()}
		if reg.printStructured(flags, out) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Switched active workspace to '%s' (%s)", reg.workspaceName, reg.db.Path())))
		}

	case "delete", "rm":
		if len(args) < 2 {
			return fmt.Errorf("usage: ws delete <name>")
		}
		if err := reg.wm.Delete(args[1]); err != nil {
			return err
		}
		out := map[string]string{"deleted": args[1]}
		if reg.printStructured(flags, out) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Workspace deleted: %s", args[1])))
		}

	default:
		return fmt.Errorf("unknown ws action '%s'. Use 'create', 'use', 'list', or 'delete'", action)
	}
	return nil
}

func (reg *Registry) cmdScope(args []string, flags ExecFlags) error {
	if len(args) == 0 {
		return reg.cmdShow([]string{"scope"}, flags)
	}

	action := strings.ToLower(args[0])
	switch action {
	case "include", "exclude":
		if len(args) < 2 {
			return fmt.Errorf("usage: scope %s <cidr/ip>", action)
		}
		return reg.addScopeRule(args[1], action, flags)

	case "add":
		if len(args) < 2 {
			return fmt.Errorf("usage: scope add <cidr/ip> [include|exclude]")
		}
		ruleType := "include"
		if len(args) >= 3 && strings.EqualFold(args[2], "exclude") {
			ruleType = "exclude"
		}
		return reg.addScopeRule(args[1], ruleType, flags)

	case "remove", "rm":
		if len(args) < 2 {
			return fmt.Errorf("usage: scope remove <pattern>")
		}
		_ = reg.db.RemoveScope(args[1])
		_ = reg.guard.LoadFromDB(reg.db)
		if reg.printStructured(flags, map[string]string{"removed": args[1]}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Scope rule removed: %s", args[1])))
		}

	case "list", "show":
		return reg.cmdShow([]string{"scope"}, flags)

	case "clear":
		_ = reg.db.ClearScope()
		_ = reg.guard.LoadFromDB(reg.db)
		if reg.printStructured(flags, map[string]string{"status": "cleared"}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatWarning("All operational scope boundaries cleared."))
		}

	default:
		return fmt.Errorf("unknown scope action '%s'. Use 'include', 'exclude', 'add', 'remove', 'list', or 'clear'", action)
	}

	return nil
}

func (reg *Registry) addScopeRule(pattern, ruleType string, flags ExecFlags) error {
	if err := reg.guard.AddRule(pattern, ruleType); err != nil {
		return err
	}
	if err := reg.db.AddScope(pattern, ruleType); err != nil {
		return err
	}
	if reg.printStructured(flags, map[string]string{"pattern": pattern, "rule_type": ruleType}) {
		return nil
	}
	if !flags.Quiet {
		fmt.Println(ui.FormatSuccess(fmt.Sprintf("Scope rule registered: %s (%s)", pattern, strings.ToUpper(ruleType))))
	}
	return nil
}

func (reg *Registry) cmdTarget(args []string, flags ExecFlags) error {
	if len(args) == 0 {
		return reg.cmdShow([]string{"targets"}, flags)
	}

	action := strings.ToLower(args[0])
	switch action {
	case "add":
		if len(args) < 2 {
			return fmt.Errorf("usage: target add <ip/cidr> [hostname] [tags]")
		}
		raw := args[1]
		hostname := ""
		tags := ""
		if len(args) >= 3 {
			hostname = args[2]
		}
		if len(args) >= 4 {
			tags = strings.Join(args[3:], " ")
		}

		if strings.Contains(raw, "/") {
			ips, err := expandCIDR(raw, 256)
			if err != nil {
				return err
			}
			added := 0
			for _, ip := range ips {
				if err := reg.guard.CheckAllowed(ip); err == nil {
					_ = reg.db.AddTarget(ip, "", tags)
					added++
				}
			}
			if reg.printStructured(flags, map[string]interface{}{"cidr": raw, "added": added}) {
				return nil
			}
			if !flags.Quiet {
				fmt.Println(ui.FormatSuccess(fmt.Sprintf("Expanded CIDR %s: added %d authorized targets", raw, added)))
			}
			return nil
		}

		if err := reg.guard.CheckAllowed(raw); err != nil {
			return fmt.Errorf("scope guard rejected target '%s': %w", raw, err)
		}

		if err := reg.db.AddTarget(raw, hostname, tags); err != nil {
			return err
		}
		if reg.printStructured(flags, map[string]string{"ip": raw, "hostname": hostname, "tags": tags}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Target added: %s", raw)))
		}

	case "remove", "rm":
		if len(args) < 2 {
			return fmt.Errorf("usage: target remove <ip>")
		}
		_ = reg.db.RemoveTarget(args[1])
		if reg.printStructured(flags, map[string]string{"removed": args[1]}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Target removed: %s", args[1])))
		}

	case "list", "show":
		return reg.cmdShow([]string{"targets"}, flags)

	case "clear":
		_ = reg.db.ClearTargets()
		if reg.printStructured(flags, map[string]string{"status": "cleared"}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatWarning("All registered targets cleared."))
		}

	default:
		return fmt.Errorf("unknown target action '%s'. Use 'add', 'remove', 'list', or 'clear'", action)
	}

	return nil
}

func (reg *Registry) cmdShow(args []string, flags ExecFlags) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: show <targets|scope|matrix|identities|graph|chokepoints|rules|stats>")
	}

	sub := strings.ToLower(args[0])
	switch sub {
	case "targets":
		list, err := reg.db.ListTargets()
		if err != nil {
			return err
		}
		if reg.printStructured(flags, list) {
			return nil
		}
		fmt.Print(ui.RenderTargetsTable(list))

	case "scope":
		rules, err := reg.db.ListScope()
		if err != nil {
			return err
		}
		if reg.printStructured(flags, rules) {
			return nil
		}
		fmt.Print(ui.RenderScopeTable(rules))

	case "matrix":
		obs, err := reg.db.ListObservations()
		if err != nil {
			return err
		}
		if reg.printStructured(flags, obs) {
			return nil
		}
		fmt.Print(ui.RenderMatrixTable(obs))

	case "identities":
		identities, err := reg.db.ListIdentities()
		if err != nil {
			return err
		}
		if reg.printStructured(flags, identities) {
			return nil
		}
		fmt.Print(ui.RenderIdentitiesTable(identities))

	case "chokepoints", "pivots":
		_ = reg.graph.BuildFromStorage(reg.db)
		chokes := reg.graph.ListChokePoints()
		if reg.printStructured(flags, chokes) {
			return nil
		}
		fmt.Print(ui.RenderChokePointsTable(chokes))

	case "rules":
		var rules []engine.SignatureRule
		if reg.rules != nil {
			rules = reg.rules.Rules()
		}
		if reg.printStructured(flags, rules) {
			return nil
		}
		fmt.Print(ui.RenderRulesTable(rules))

	case "graph":
		_ = reg.graph.BuildFromStorage(reg.db)
		source := ""
		target := ""
		for i := 1; i < len(args); i++ {
			if args[i] == "--source" && i+1 < len(args) {
				source = args[i+1]
				i++
			} else if args[i] == "--target" && i+1 < len(args) {
				target = args[i+1]
				i++
			}
		}

		if source != "" && target != "" {
			path, err := reg.graph.DijkstraShortestPath(source, target)
			if err != nil {
				return err
			}
			if reg.printStructured(flags, path) {
				return nil
			}
			fmt.Print(ui.RenderGraphPathTable(path))
		} else {
			nodes, edges := reg.graph.Snapshot()
			chokes := reg.graph.ListChokePoints()
			if reg.printStructured(flags, map[string]interface{}{
				"nodes":        nodes,
				"edges":        edges,
				"choke_points": chokes,
			}) {
				return nil
			}
			fmt.Println(ui.HeaderStyle.Render(fmt.Sprintf("Attack Exposure Graph: %d Nodes, %d Edges (%d IT-to-OT Choke Points)", len(nodes), len(edges), len(chokes))))
			if len(chokes) > 0 {
				fmt.Print(ui.RenderChokePointsTable(chokes))
			}
			fmt.Println(ui.MutedStyle.Render("Use 'show graph --source <IP> --target <IP>' to analyze shortest attack paths.\n"))
		}

	case "stats":
		inc, exc := reg.guard.Summary()
		targets, _ := reg.db.ListTargets()
		obs, _ := reg.db.ListObservations()
		identities, _ := reg.db.ListIdentities()
		stats := map[string]interface{}{
			"workspace":        reg.workspaceName,
			"scope_includes":   inc,
			"scope_excludes":   exc,
			"targets_count":    len(targets),
			"matrix_count":     len(obs),
			"identities_count": len(identities),
			"db_path":          reg.db.Path(),
		}
		if reg.printStructured(flags, stats) {
			return nil
		}
		fmt.Println(ui.HeaderStyle.Render("Falcon ToolKit Operational Metrics"))
		fmt.Printf("  - Workspace:         %s\n", reg.workspaceName)
		fmt.Printf("  - Scope Boundaries:  +%d includes / -%d excludes\n", inc, exc)
		fmt.Printf("  - Active Targets:    %d\n", len(targets))
		fmt.Printf("  - Open Matrix Ports: %d\n", len(obs))
		fmt.Printf("  - Fused Identities:  %d\n", len(identities))
		fmt.Printf("  - Database Store:    %s\n\n", reg.db.Path())

	default:
		return fmt.Errorf("unknown show category '%s'. Valid options: targets, scope, matrix, identities, graph, chokepoints, rules, stats", sub)
	}

	return nil
}

func (reg *Registry) cmdAssess(args []string, flags ExecFlags) error {
	targetsRaw := ""
	profileName := "adaptive"
	isDryRun := false
	workers := flags.Workers
	rate := flags.Rate
	output := ""

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--targets":
			if i+1 < len(args) {
				targetsRaw = args[i+1]
				i++
			}
		case "--profile":
			if i+1 < len(args) {
				profileName = args[i+1]
				i++
			}
		case "--dry-run":
			isDryRun = true
		case "--output", "-o":
			if i+1 < len(args) {
				output = args[i+1]
				i++
			}
		}
	}

	if targetsRaw != "" {
		if strings.Contains(targetsRaw, "/") {
			ips, err := expandCIDR(targetsRaw, 256)
			if err != nil {
				return err
			}
			for _, ip := range ips {
				if err := reg.guard.CheckAllowed(ip); err == nil {
					_ = reg.db.AddTarget(ip, "", "assess")
				}
			}
		} else {
			if err := reg.guard.CheckAllowed(targetsRaw); err == nil {
				_ = reg.db.AddTarget(targetsRaw, "", "assess")
			}
		}
	}

	auditArgs := []string{"audit", "--profile", profileName}
	if isDryRun {
		auditArgs = append(auditArgs, "--dry-run")
	}
	if workers > 0 {
		flags.Workers = workers
	}
	if rate > 0 {
		flags.Rate = rate
	}

	if err := reg.cmdRun(auditArgs, flags); err != nil {
		return err
	}

	if output != "" && !isDryRun {
		format := "html"
		switch {
		case strings.HasSuffix(output, ".json"):
			format = "json"
		case strings.HasSuffix(output, ".md"):
			format = "md"
		case strings.HasSuffix(output, ".csv"):
			format = "csv"
		}
		return reg.cmdReport([]string{format, output}, flags)
	}

	return nil
}

func (reg *Registry) cmdRun(args []string, flags ExecFlags) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: run <audit|probe|net> [--profile P] [--dry-run] [--target IP]")
	}

	action := strings.ToLower(args[0])
	switch action {
	case "audit", "scan":
		profileName := "adaptive"
		isDryRun := false
		workers := flags.Workers
		rate := flags.Rate
		filterTarget := ""

		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--dry-run":
				isDryRun = true
			case "--profile":
				if i+1 < len(args) {
					profileName = args[i+1]
					i++
				}
			case "--target":
				if i+1 < len(args) {
					filterTarget = args[i+1]
					i++
				}
			}
		}

		eng := engine.NewAssessmentEngine(reg.db, reg.guard, reg.graph, reg.fusion, reg.rules, reg.bus)
		opts := engine.AuditOptions{
			Workspace:    reg.workspaceName,
			Profile:      profileName,
			Workers:      workers,
			Rate:         rate,
			DryRun:       isDryRun,
			FilterTarget: filterTarget,
		}

		if isDryRun {
			plan, err := eng.PlanDryRun(opts)
			if err != nil {
				return err
			}
			if reg.printStructured(flags, plan) {
				return nil
			}
			fmt.Print(ui.RenderDryRunCard(ui.DryRunSummary{
				InScopeCount: len(plan.InScopeTargets),
				DroppedCount: len(plan.DroppedTargets),
				ProfileName:  plan.ProfileName,
				Workers:      plan.Workers,
				Rate:         plan.Rate,
				Protocols:    plan.Protocols,
			}))
			return nil
		}

		if !flags.Quiet && !flags.JSON && !flags.JSONL {
			prof := engine.GetProfile(profileName)
			w := prof.Workers
			if workers > 0 {
				w = workers
			}
			r := prof.Rate
			if rate > 0 {
				r = rate
			}
			fmt.Println(ui.FormatInfo(fmt.Sprintf("Starting %s assessment across workspace '%s' (%d workers | %.0f pps max)...",
				prof.Name, reg.workspaceName, w, r)))
		}

		summary, err := eng.RunAudit(context.Background(), opts)
		if err != nil {
			return err
		}

		if reg.printStructured(flags, summary) {
			return nil
		}
		if !flags.Quiet {
			for _, f := range summary.Findings {
				fmt.Printf("  %s %s:%d [%s] %s\n", ui.IconBolt, f.TargetIP, f.Port, f.Service, f.Banner)
			}
			if len(summary.ThrottledOTHosts) > 0 {
				fmt.Println(ui.FormatWarning(fmt.Sprintf("Adaptive OT throttling engaged on: %s", strings.Join(summary.ThrottledOTHosts, ", "))))
			}
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Audit complete in %dms (%d findings). Run 'show matrix' or 'show chokepoints' to inspect.",
				summary.DurationMs, summary.FindingsCount)))
		}

	case "probe":
		target := ""
		port := 0
		for i := 1; i < len(args); i++ {
			if args[i] == "--target" && i+1 < len(args) {
				target = args[i+1]
				i++
			} else if args[i] == "--port" && i+1 < len(args) {
				port, _ = strconv.Atoi(args[i+1])
				i++
			}
		}
		if target == "" || port <= 0 {
			return fmt.Errorf("usage: run probe --target <ip> --port <port>")
		}
		if err := reg.guard.CheckAllowed(target); err != nil {
			return fmt.Errorf("scope guard boundary rejected target '%s': %w", target, err)
		}

		eng := engine.NewAssessmentEngine(reg.db, reg.guard, reg.graph, reg.fusion, reg.rules, reg.bus)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		finding := eng.ProbeSingle(ctx, target, port, "tcp", "custom", 3*time.Second)
		if finding == nil {
			if reg.printStructured(flags, map[string]interface{}{"target": target, "port": port, "state": "closed/filtered"}) {
				return nil
			}
			if !flags.Quiet {
				fmt.Println(ui.FormatWarning(fmt.Sprintf("No response from %s:%d", target, port)))
			}
			return nil
		}
		if reg.printStructured(flags, finding) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("%s:%d [%s] %s", finding.TargetIP, finding.Port, finding.Service, finding.Banner)))
		}

	case "net":
		return reg.cmdCoreNet(args[1:], flags)

	default:
		return fmt.Errorf("unknown run action '%s'. Use 'audit', 'probe', or 'net'", action)
	}

	return nil
}

func (reg *Registry) cmdCoreNet(args []string, flags ExecFlags) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: run net <traceroute|egress|dns> <target> [--port P]")
	}
	sub := strings.ToLower(args[0])
	target := args[1]
	port := 0
	for i := 2; i < len(args); i++ {
		if args[i] == "--port" && i+1 < len(args) {
			port, _ = strconv.Atoi(args[i+1])
			i++
		}
	}

	if err := reg.guard.CheckAllowed(target); err != nil {
		return fmt.Errorf("scope guard rejected target '%s': %w", target, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	switch sub {
	case "traceroute", "trace":
		hops, err := protocols.SmartTraceroute(ctx, target, port, 5, 2*time.Second)
		if err != nil {
			return err
		}
		if reg.printStructured(flags, hops) {
			return nil
		}
		for _, h := range hops {
			state := ui.IconCross
			if h.Reachable {
				state = ui.IconCheck
			}
			fmt.Printf("  %s Hop %d -> %s:%d (%.2f ms) %s\n", state, h.Hop, h.Target, h.Port, h.RTTMs, h.Note)
		}

	case "egress":
		res := protocols.TestEgress(ctx, target, nil, 2*time.Second)
		if reg.printStructured(flags, res) {
			return nil
		}
		for _, r := range res {
			if r.Allowed {
				fmt.Println(ui.FormatSuccess(fmt.Sprintf("Egress %s:%d ALLOWED (%.2f ms)", r.Target, r.Port, r.RTTMs)))
			} else {
				fmt.Println(ui.FormatWarning(fmt.Sprintf("Egress %s:%d BLOCKED (%s)", r.Target, r.Port, r.Details)))
			}
		}

	case "dns":
		res, err := protocols.AuditDNS(ctx, target, port, 2*time.Second)
		if err != nil {
			return err
		}
		if reg.printStructured(flags, res) {
			return nil
		}
		fmt.Println(ui.FormatSuccess(res.Details))

	default:
		return fmt.Errorf("unknown net tool '%s'. Use 'traceroute', 'egress', or 'dns'", sub)
	}
	return nil
}

func (reg *Registry) cmdBaseline(args []string, flags ExecFlags) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch strings.ToLower(args[0]) {
	case "save":
		if len(args) < 2 {
			return fmt.Errorf("usage: baseline save <name>")
		}
		snap, err := engine.SaveBaseline(reg.db, args[1])
		if err != nil {
			return err
		}
		if reg.printStructured(flags, snap) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Saved baseline %q (%d targets, %d observations)",
				snap.Name, len(snap.Targets), len(snap.Observations))))
		}

	case "list":
		list, err := reg.db.ListBaselines()
		if err != nil {
			return err
		}
		if reg.printStructured(flags, list) {
			return nil
		}
		if len(list) == 0 {
			fmt.Println(ui.MutedStyle.Render("  No baselines saved. Use 'baseline save <name>' to snapshot current state."))
			return nil
		}
		for _, b := range list {
			fmt.Printf("  %s %-24s %s\n", ui.IconBolt, b.Name, b.CreatedAt.Format("2006-01-02 15:04:05 UTC"))
		}

	default:
		return fmt.Errorf("usage: baseline <save <name> | list>")
	}
	return nil
}

func (reg *Registry) cmdDiff(args []string, flags ExecFlags) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: diff <baseline>")
	}
	rep, err := engine.DiffBaseline(reg.db, reg.bus, args[0])
	if err != nil {
		return err
	}
	if reg.printStructured(flags, rep) {
		return nil
	}
	fmt.Print(ui.RenderDriftReport(rep))
	return nil
}

func (reg *Registry) cmdSimulate(args []string, flags ExecFlags) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: simulate <compromise <ip> | block <src-cidr> <dst-cidr> [--port P]>")
	}
	_ = reg.graph.BuildFromStorage(reg.db)

	mode := strings.ToLower(args[0])
	switch mode {
	case "compromise":
		res, err := reg.graph.SimulateCompromise(args[1])
		if err != nil {
			return err
		}
		if reg.printStructured(flags, res) {
			return nil
		}
		fmt.Print(ui.RenderCompromiseSimulation(res))

	case "block":
		if len(args) < 3 {
			return fmt.Errorf("usage: simulate block <src-cidr> <dst-cidr> [--port <port>] [--proto tcp|udp]")
		}
		spec := engine.BlockRuleSpec{
			SrcCIDR: args[1],
			DstCIDR: args[2],
			Proto:   "tcp",
		}
		for i := 3; i < len(args); i++ {
			if args[i] == "--port" && i+1 < len(args) {
				spec.Port, _ = strconv.Atoi(args[i+1])
				i++
			} else if args[i] == "--proto" && i+1 < len(args) {
				spec.Proto = args[i+1]
				i++
			}
		}
		res, err := reg.graph.SimulateBlock(spec)
		if err != nil {
			return err
		}
		if reg.printStructured(flags, res) {
			return nil
		}
		fmt.Print(ui.RenderBlockSimulation(res))

	default:
		return fmt.Errorf("unknown simulate mode %q (use 'compromise' or 'block')", mode)
	}
	return nil
}

func (reg *Registry) cmdExport(args []string, flags ExecFlags) error {
	if len(args) < 1 || strings.ToLower(args[0]) != "firewall" {
		return fmt.Errorf("usage: export firewall --format <iptables|nftables|cisco> [--src CIDR --dst CIDR --port P --proto tcp|udp --out FILE]")
	}

	format := "iptables"
	src := "10.0.0.0/24"
	dst := "10.10.0.0/24"
	port := 502
	proto := "tcp"
	outFile := ""

	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--format":
			if i+1 < len(args) {
				format = args[i+1]
				i++
			}
		case "--src":
			if i+1 < len(args) {
				src = args[i+1]
				i++
			}
		case "--dst":
			if i+1 < len(args) {
				dst = args[i+1]
				i++
			}
		case "--port":
			if i+1 < len(args) {
				port, _ = strconv.Atoi(args[i+1])
				i++
			}
		case "--proto":
			if i+1 < len(args) {
				proto = args[i+1]
				i++
			}
		case "--out", "-o":
			if i+1 < len(args) {
				outFile = args[i+1]
				i++
			}
		}
	}

	spec := engine.BlockRuleSpec{SrcCIDR: src, DstCIDR: dst, Port: port, Proto: proto}
	rendered, err := engine.ExportFirewallRules([]engine.BlockRuleSpec{spec}, format)
	if err != nil {
		return err
	}

	if outFile != "" {
		if err := os.WriteFile(outFile, []byte(rendered), 0644); err != nil {
			return err
		}
	}

	if reg.printStructured(flags, map[string]string{
		"format": format,
		"output": outFile,
		"rules":  rendered,
	}) {
		return nil
	}
	fmt.Println(rendered)
	if outFile != "" && !flags.Quiet {
		fmt.Println(ui.FormatSuccess(fmt.Sprintf("Firewall rules written to %s", outFile)))
	}
	return nil
}

func (reg *Registry) cmdImport(args []string, flags ExecFlags) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: import <hosts|l2> <filepath>")
	}

	format := strings.ToLower(args[0])
	filePath := args[1]

	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading file '%s': %w", filePath, err)
	}

	switch format {
	case "hosts", "txt":
		scanner := bufio.NewScanner(strings.NewReader(string(rawBytes)))
		count := 0
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Fields(line)
			ip := parts[0]
			host := ""
			if len(parts) > 1 {
				host = parts[1]
			}
			if err := reg.guard.CheckAllowed(ip); err == nil {
				_ = reg.db.AddTarget(ip, host, "imported")
				count++
			}
		}
		if reg.printStructured(flags, map[string]interface{}{"imported_hosts": count, "file": filePath}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Imported %d targets from %s", count, filePath)))
		}

	case "l2", "arp", "lldp", "cdp":
		records := protocols.ParseL2Text(string(rawBytes))
		saved := 0
		for _, r := range records {
			if r.LocalIP != "" && reg.guard.CheckAllowed(r.LocalIP) != nil {
				continue
			}
			_ = reg.db.SaveL2Link(storage.L2Link{
				LocalIP:      r.LocalIP,
				RemoteDevice: r.RemoteDevice,
				RemotePort:   r.RemotePort,
				VLANID:       r.VLANID,
				MACAddress:   r.MACAddress,
				Proto:        r.Proto,
			})
			if r.LocalIP != "" && r.MACAddress != "" {
				reg.fusion.Ingest(engine.TelemetrySignal{
					IP:          r.LocalIP,
					MACAddress:  r.MACAddress,
					SourceProto: r.Proto,
				})
			}
			saved++
		}
		_ = reg.graph.BuildFromStorage(reg.db)
		if reg.printStructured(flags, map[string]interface{}{"imported_l2_links": saved, "file": filePath}) {
			return nil
		}
		if !flags.Quiet {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("Imported %d L2 ARP/LLDP/CDP records from %s", saved, filePath)))
		}

	default:
		return fmt.Errorf("import format '%s' not implemented. Use 'hosts' or 'l2'", format)
	}

	return nil
}

func (reg *Registry) cmdReport(args []string, flags ExecFlags) error {
	format := "html"
	outFile := ""

	if len(args) >= 1 {
		format = strings.ToLower(args[0])
	}
	if len(args) >= 2 {
		outFile = args[1]
	}

	exp := report.NewExporter(reg.db, reg.guard, reg.graph)

	var res *report.ExportResult
	var err error

	switch format {
	case "html":
		if outFile == "" {
			outFile = "falcon-report.html"
		}
		res, err = exp.ExportHTML(outFile)
	case "json":
		if outFile == "" {
			outFile = "falcon-evidence.json"
		}
		res, err = exp.ExportJSON(outFile)
	case "md", "markdown":
		if outFile == "" {
			outFile = "falcon-report.md"
		}
		res, err = exp.ExportMarkdown(outFile)
	case "csv":
		if outFile == "" {
			outFile = "falcon-matrix.csv"
		}
		res, err = exp.ExportCSV(outFile)
	default:
		return fmt.Errorf("unknown report format '%s'. Options: html, json, md, csv", format)
	}

	if err != nil {
		return err
	}

	if reg.printStructured(flags, res) {
		return nil
	}
	if !flags.Quiet {
		fmt.Print(ui.RenderManifestBox(res.ReportPath, res.ManifestPath, res.SHA256))
	}
	return nil
}

func (reg *Registry) cmdServe(args []string, flags ExecFlags) error {
	bindAddr := "127.0.0.1:8080"
	for i := 0; i < len(args); i++ {
		if args[i] == "--bind" && i+1 < len(args) {
			bindAddr = args[i+1]
			i++
		} else if args[i] == "--port" && i+1 < len(args) {
			bindAddr = "127.0.0.1:" + args[i+1]
			i++
		}
	}

	srv := api.NewServer(api.Config{BindAddr: bindAddr}, reg.db, reg.wm, reg.guard, reg.graph, reg.bus)
	errChan := make(chan error, 1)
	go func() {
		errChan <- srv.Start()
	}()

	select {
	case err := <-errChan:
		return err
	case <-time.After(300 * time.Millisecond):
		if !flags.Quiet && !flags.JSON && !flags.JSONL {
			fmt.Println(ui.FormatSuccess(fmt.Sprintf("REST + SSE API daemon listening at http://%s", bindAddr)))
			fmt.Printf("  - Status API:     http://%s/api/v1/status\n", bindAddr)
			fmt.Printf("  - SSE Events:     http://%s/api/v1/events\n", bindAddr)
			fmt.Printf("  - Targets API:    http://%s/api/v1/targets\n", bindAddr)
			fmt.Printf("  - Graph API:      http://%s/api/v1/graph\n", bindAddr)
			fmt.Printf("  - Simulate API:   http://%s/api/v1/simulate\n", bindAddr)
			fmt.Printf("  - Diff API:       http://%s/api/v1/diff\n", bindAddr)
			fmt.Printf("  - Workspaces API: http://%s/api/v1/workspaces\n", bindAddr)
		}
	}

	if !reg.interactive {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case err := <-errChan:
			return err
		case <-sigCh:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return srv.Shutdown(ctx)
		}
	}

	return nil
}

func splitArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	var quoteChar rune

	for _, r := range line {
		switch {
		case inQuote:
			if r == quoteChar {
				inQuote = false
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			inQuote = true
			quoteChar = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func expandCIDR(cidr string, maxHosts int) ([]string, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	var ips []string
	for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip); incIP(ip) {
		ips = append(ips, ip.String())
		if len(ips) > maxHosts {
			break
		}
	}

	if len(ips) > 2 {
		return ips[1 : len(ips)-1], nil
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
