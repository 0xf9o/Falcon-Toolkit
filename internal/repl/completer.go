package repl

import (
	"strings"

	"github.com/ergochat/readline"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

// BuildCompleter constructs the tab-completion hierarchy for the Falcon REPL.
func BuildCompleter(dbProvider func() *storage.DB) readline.AutoCompleter {
	completer := readline.NewPrefixCompleter(
		readline.PcItem("version"),
		readline.PcItem("doctor"),
		readline.PcItem("ws",
			readline.PcItem("create"),
			readline.PcItem("use"),
			readline.PcItem("list"),
			readline.PcItem("delete"),
		),
		readline.PcItem("scope",
			readline.PcItem("include"),
			readline.PcItem("exclude"),
			readline.PcItem("add"),
			readline.PcItem("remove"),
			readline.PcItem("list"),
			readline.PcItem("clear"),
		),
		readline.PcItem("target",
			readline.PcItem("add"),
			readline.PcItem("remove"),
			readline.PcItem("list"),
			readline.PcItem("clear"),
		),
		readline.PcItem("run",
			readline.PcItem("audit",
				readline.PcItem("--profile",
					readline.PcItem("adaptive"),
					readline.PcItem("ot-safe"),
					readline.PcItem("balanced"),
					readline.PcItem("fast"),
				),
				readline.PcItem("--dry-run"),
				readline.PcItem("--workers"),
				readline.PcItem("--rate"),
				readline.PcItem("--target"),
			),
			readline.PcItem("probe",
				readline.PcItem("--target"),
				readline.PcItem("--port"),
			),
			readline.PcItem("net",
				readline.PcItem("traceroute"),
				readline.PcItem("egress"),
				readline.PcItem("dns"),
			),
		),
		readline.PcItem("scan",
			readline.PcItem("--profile",
				readline.PcItem("adaptive"),
				readline.PcItem("ot-safe"),
				readline.PcItem("balanced"),
				readline.PcItem("fast"),
			),
			readline.PcItem("--dry-run"),
			readline.PcItem("--workers"),
			readline.PcItem("--rate"),
			readline.PcItem("--target"),
		),
		readline.PcItem("assess",
			readline.PcItem("--targets"),
			readline.PcItem("--profile",
				readline.PcItem("adaptive"),
				readline.PcItem("ot-safe"),
				readline.PcItem("balanced"),
				readline.PcItem("fast"),
			),
			readline.PcItem("--dry-run"),
			readline.PcItem("--workers"),
			readline.PcItem("--rate"),
			readline.PcItem("--output"),
		),
		readline.PcItem("baseline",
			readline.PcItem("save"),
			readline.PcItem("list"),
		),
		readline.PcItem("diff"),
		readline.PcItem("simulate",
			readline.PcItem("compromise"),
			readline.PcItem("block"),
		),
		readline.PcItem("export",
			readline.PcItem("firewall",
				readline.PcItem("--format",
					readline.PcItem("iptables"),
					readline.PcItem("nftables"),
					readline.PcItem("cisco"),
				),
			),
		),
		readline.PcItem("show",
			readline.PcItem("targets"),
			readline.PcItem("scope"),
			readline.PcItem("matrix"),
			readline.PcItem("identities"),
			readline.PcItem("chokepoints"),
			readline.PcItem("rules"),
			readline.PcItem("graph",
				readline.PcItem("--source"),
				readline.PcItem("--target"),
			),
			readline.PcItem("stats"),
		),
		readline.PcItem("import",
			readline.PcItem("hosts"),
			readline.PcItem("l2"),
		),
		readline.PcItem("report",
			readline.PcItem("html"),
			readline.PcItem("json"),
			readline.PcItem("md"),
			readline.PcItem("csv"),
		),
		readline.PcItem("serve",
			readline.PcItem("--bind"),
			readline.PcItem("--port"),
		),
		readline.PcItem("help"),
		readline.PcItem("clear"),
		readline.PcItem("exit"),
		readline.PcItem("quit"),
	)

	return &dynamicCompleter{
		prefix:     completer,
		dbProvider: dbProvider,
	}
}

type dynamicCompleter struct {
	prefix     *readline.PrefixCompleter
	dbProvider func() *storage.DB
}

func (d *dynamicCompleter) Do(line []rune, pos int) (newLine [][]rune, length int) {
	str := string(line[:pos])
	fields := strings.Fields(str)

	if len(fields) >= 2 && (fields[0] == "target" && fields[1] == "remove" || strings.HasSuffix(str, "--target ")) {
		if d.dbProvider != nil {
			if db := d.dbProvider(); db != nil {
				targets, err := db.ListTargets()
				if err == nil && len(targets) > 0 {
					var matches [][]rune
					lastWord := ""
					if len(fields) >= 3 && !strings.HasSuffix(str, " ") {
						lastWord = fields[len(fields)-1]
					}
					for _, t := range targets {
						if lastWord == "" || strings.HasPrefix(t.IP, lastWord) {
							matches = append(matches, []rune(t.IP[len(lastWord):]))
						}
					}
					if len(matches) > 0 {
						return matches, len(lastWord)
					}
				}
			}
		}
	}

	return d.prefix.Do(line, pos)
}
