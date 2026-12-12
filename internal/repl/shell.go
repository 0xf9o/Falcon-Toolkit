package repl

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ergochat/readline"
	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
	"github.com/falcon-toolkit/falcon/internal/ui"
)

// Shell manages the interactive REPL controller.
type Shell struct {
	registry *Registry
}

// New creates a new interactive REPL shell.
func New(wm *storage.WorkspaceManager, db *storage.DB, guard *engine.ScopeGuard, graph *engine.AttackGraph, fusion *engine.FusionEngine, rules *engine.RuleEngine, bus *engine.EventBus) *Shell {
	reg := NewRegistry(wm, db, guard, graph, fusion, rules, bus)
	reg.SetInteractive(true)
	return &Shell{
		registry: reg,
	}
}

// Run starts the interactive REPL loop with persistent history.
func (sh *Shell) Run() error {
	historyFile := sh.getHistoryPath()
	_ = os.MkdirAll(filepath.Dir(historyFile), 0755)

	completer := BuildCompleter(sh.registry.ActiveDB)

	rl, err := readline.NewEx(&readline.Config{
		Prompt:          sh.getPrompt(),
		HistoryFile:     historyFile,
		AutoComplete:    completer,
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
	})
	if err != nil {
		return fmt.Errorf("initializing readline: %w", err)
	}
	defer rl.Close()

	fmt.Print(ui.RenderBanner())
	sh.printStatus()

	for {
		rl.SetPrompt(sh.getPrompt())
		line, err := rl.Readline()
		if err != nil {
			if err == readline.ErrInterrupt {
				continue
			} else if err == io.EOF {
				break
			}
			return err
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if err := sh.registry.Execute(line); err != nil {
			fmt.Printf("  %s %s\n", ui.FormatError("Error:"), err.Error())
		}
	}

	fmt.Println(ui.MutedStyle.Render("\nFalcon session closed."))
	return nil
}

func (sh *Shell) getPrompt() string {
	targets, _ := sh.registry.ActiveDB().ListTargets()
	inc, exc := sh.registry.guard.Summary()
	ws := sh.registry.ActiveWorkspace()

	badge := fmt.Sprintf("%s | %dt | +%d/-%d", ws, len(targets), inc, exc)
	return fmt.Sprintf("%s %s %s ",
		ui.PromptPrefixStyle.Render("falcon"),
		ui.PromptBadgeStyle.Render(badge),
		ui.PromptArrowStyle.Render(">"),
	)
}

func (sh *Shell) printStatus() {
	targets, _ := sh.registry.ActiveDB().ListTargets()
	inc, exc := sh.registry.guard.Summary()
	ruleCount := 0
	if sh.registry.rules != nil {
		ruleCount = len(sh.registry.rules.Rules())
	}

	status := ui.StatusInfo{
		Workspace:     sh.registry.ActiveWorkspace(),
		ScopeIncludes: inc,
		ScopeExcludes: exc,
		TargetCount:   len(targets),
		RuleCount:     ruleCount,
		DBPath:        sh.registry.ActiveDB().Path(),
		ProfileName:   engine.ProfileAdaptive.Name,
		Concurrency:   engine.ProfileAdaptive.Workers,
		RateLimit:     engine.ProfileAdaptive.Rate,
	}

	fmt.Print(ui.RenderStatusBar(status))
	fmt.Printf("  %s %s  %s  %s  %s  %s\n\n",
		ui.MutedStyle.Render("Quick start:"),
		ui.CodeStyle.Render("doctor"),
		ui.CodeStyle.Render("ws list"),
		ui.CodeStyle.Render("scope include <cidr>"),
		ui.CodeStyle.Render("scan --dry-run"),
		ui.CodeStyle.Render("help"),
	)
}

func (sh *Shell) getHistoryPath() string {
	if _, err := os.Stat(".falcon"); err == nil {
		return filepath.Join(".falcon", "history")
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".falcon_history")
	}
	return filepath.Join(".falcon", "history")
}
