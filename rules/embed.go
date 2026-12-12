package rules

import "embed"

// FS embeds all built-in IT, Core Net, and OT/ICS YAML signature rules.
//
//go:embed it/*.yaml net/*.yaml ot/*.yaml
var FS embed.FS
