package engine

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/falcon-toolkit/falcon/rules"
	"gopkg.in/yaml.v3"
)

// SignatureRule represents an embedded YAML detection signature for IT, Core Net, or OT/ICS.
type SignatureRule struct {
	ID           string   `yaml:"id" json:"id"`
	Name         string   `yaml:"name" json:"name"`
	Category     string   `yaml:"category" json:"category"` // "it", "net", "ot"
	Severity     string   `yaml:"severity" json:"severity"` // "low", "medium", "high", "critical"
	Protocol     string   `yaml:"protocol" json:"protocol"`
	Ports        []int    `yaml:"ports" json:"ports"`
	Proto        string   `yaml:"proto" json:"proto"` // "tcp", "udp"
	IsOT         bool     `yaml:"is_ot" json:"is_ot"`
	MatchBanners []string `yaml:"match_banners" json:"match_banners"`
	Description  string   `yaml:"description" json:"description"`
	Remediation  string   `yaml:"remediation" json:"remediation"`
}

// RuleMatch links a matched signature rule to an observed service.
type RuleMatch struct {
	RuleID      string `json:"rule_id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	IsOT        bool   `json:"is_ot"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
}

// RuleEngine holds parsed signature rules loaded from embedded FS.
type RuleEngine struct {
	rules []SignatureRule
}

// LoadEmbeddedRules loads all YAML signature rules embedded under rules/it, rules/net, and rules/ot.
func LoadEmbeddedRules() (*RuleEngine, error) {
	return LoadRulesFromFS(rules.FS)
}

// LoadRulesFromFS loads all *.yaml rules from any fs.FS.
func LoadRulesFromFS(fsys fs.FS) (*RuleEngine, error) {
	var loaded []SignatureRule

	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		raw, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("reading rule %s: %w", path, err)
		}

		var rule SignatureRule
		if err := yaml.Unmarshal(raw, &rule); err != nil {
			return fmt.Errorf("parsing rule %s: %w", path, err)
		}
		if rule.ID == "" {
			rule.ID = strings.TrimSuffix(filepath.Base(path), ext)
		}
		if rule.Category == "" {
			parts := strings.Split(filepath.ToSlash(path), "/")
			if len(parts) > 1 {
				rule.Category = parts[0]
			}
		}
		if strings.EqualFold(rule.Category, "ot") {
			rule.IsOT = true
		}
		loaded = append(loaded, rule)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(loaded, func(i, j int) bool {
		return loaded[i].ID < loaded[j].ID
	})

	return &RuleEngine{rules: loaded}, nil
}

// Rules returns all loaded signature rules.
func (re *RuleEngine) Rules() []SignatureRule {
	if re == nil {
		return nil
	}
	out := make([]SignatureRule, len(re.rules))
	copy(out, re.rules)
	return out
}

// Match evaluates an observed port/protocol/service/banner against all loaded YAML rules.
func (re *RuleEngine) Match(port int, proto, service, banner string) []RuleMatch {
	if re == nil {
		return nil
	}
	var matches []RuleMatch
	bannerLower := strings.ToLower(banner + " " + service)

	for _, r := range re.rules {
		portMatch := len(r.Ports) == 0
		for _, p := range r.Ports {
			if p == port {
				portMatch = true
				break
			}
		}
		if !portMatch {
			continue
		}

		if r.Proto != "" && proto != "" && !strings.EqualFold(r.Proto, proto) && !r.IsOT {
			// Allow OT ports regardless of transport if banner matches, otherwise enforce proto match.
			if len(r.MatchBanners) == 0 {
				continue
			}
		}

		matched := len(r.MatchBanners) == 0
		for _, kw := range r.MatchBanners {
			if strings.Contains(bannerLower, strings.ToLower(kw)) {
				matched = true
				break
			}
		}

		if matched {
			matches = append(matches, RuleMatch{
				RuleID:      r.ID,
				Name:        r.Name,
				Category:    r.Category,
				Severity:    r.Severity,
				IsOT:        r.IsOT,
				Description: r.Description,
				Remediation: r.Remediation,
			})
		}
	}
	return matches
}

// IsOTPort returns true if any embedded OT rule covers this port.
func (re *RuleEngine) IsOTPort(port int) bool {
	if re == nil {
		return false
	}
	for _, r := range re.rules {
		if !r.IsOT {
			continue
		}
		for _, p := range r.Ports {
			if p == port {
				return true
			}
		}
	}
	return false
}
