package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/repl"
	"github.com/falcon-toolkit/falcon/internal/storage"
	"github.com/falcon-toolkit/falcon/internal/ui"
)

func main() {
	bus := engine.NewEventBus()
	defer bus.Close()

	rulesEngine, err := engine.LoadEmbeddedRules()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fatal loading embedded YAML rules: %v\n", err)
		os.Exit(1)
	}

	wm := storage.NewWorkspaceManager("")
	var db *storage.DB

	// Honor explicit FALCON_DB override, otherwise open active/requested workspace under .falcon/workspaces/
	if envDB := strings.TrimSpace(os.Getenv("FALCON_DB")); envDB != "" {
		db, err = storage.Open(envDB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Fatal initializing SQLite storage (%s): %v\n", envDB, err)
			os.Exit(1)
		}
	} else {
		targetWS := extractWorkspaceArg(os.Args[1:])
		if targetWS == "" {
			targetWS = wm.Active()
		}
		_, db, err = wm.OpenOrCreate(targetWS)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Fatal initializing workspace %q: %v\n", targetWS, err)
			os.Exit(1)
		}
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()

	guard := engine.NewScopeGuard(false)
	guard.SetEventBus(bus)
	_ = guard.LoadFromDB(db)

	graph := engine.NewAttackGraph()
	graph.SetEventBus(bus)
	_ = graph.BuildFromStorage(db)

	fusion := engine.NewFusionEngine(db)
	fusion.SetEventBus(bus)

	// Mode 1: Direct CLI Automation Mode
	if len(os.Args) > 1 {
		rawInput := joinCLIArgs(os.Args[1:])
		if rawInput == "-h" || rawInput == "--help" {
			rawInput = "help"
		} else if rawInput == "-v" || rawInput == "--version" {
			rawInput = "version"
		}

		registry := repl.NewRegistry(wm, db, guard, graph, fusion, rulesEngine, bus)
		err := registry.Execute(rawInput)
		// Ensure the active DB handle (possibly switched via --workspace) is closed cleanly.
		if active := registry.ActiveDB(); active != nil && active != db {
			_ = active.Close()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s %s\n", ui.FormatError("CLI Execution Error:"), err.Error())
			os.Exit(1)
		}
		return
	}

	// Mode 2: Interactive REPL Shell Mode
	shell := repl.New(wm, db, guard, graph, fusion, rulesEngine, bus)
	if err := shell.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "REPL shell error: %v\n", err)
		os.Exit(1)
	}
}

func extractWorkspaceArg(args []string) string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "--workspace" || args[i] == "-w") && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "--workspace=") {
			return strings.TrimPrefix(args[i], "--workspace=")
		}
	}
	return ""
}

func joinCLIArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t") {
			quoted[i] = `"` + a + `"`
		} else {
			quoted[i] = a
		}
	}
	return strings.Join(quoted, " ")
}
