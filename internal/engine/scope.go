package engine

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/falcon-toolkit/falcon/internal/storage"
)

var (
	ErrOutOfScope = errors.New("target is explicitly excluded or out of authorized scope")
	ErrNotInScope = errors.New("target does not fall within any authorized inclusion CIDR boundaries")
	ErrInvalidIP  = errors.New("invalid IP or CIDR specification")
)

// ScopeGuard provides a hard boundary enforcement barrier.
// Sockets and network packets MUST NOT be dispatched to any destination
// without passing ScopeGuard validation.
type ScopeGuard struct {
	mu            sync.RWMutex
	includedCIDRs []*net.IPNet
	includedIPs   []net.IP
	excludedCIDRs []*net.IPNet
	excludedIPs   []net.IP
	strict        bool
	bus           *EventBus
}

// NewScopeGuard creates an empty ScopeGuard.
func NewScopeGuard(strict bool) *ScopeGuard {
	return &ScopeGuard{
		strict: strict,
	}
}

// SetEventBus attaches an EventBus so blocked target checks emit scope.blocked events.
func (sg *ScopeGuard) SetEventBus(bus *EventBus) {
	sg.mu.Lock()
	defer sg.mu.Unlock()
	sg.bus = bus
}

// LoadFromDB compiles scope rules stored in SQLite into memory.
func (sg *ScopeGuard) LoadFromDB(db *storage.DB) error {
	rules, err := db.ListScope()
	if err != nil {
		return err
	}

	sg.mu.Lock()
	defer sg.mu.Unlock()

	sg.includedCIDRs = nil
	sg.includedIPs = nil
	sg.excludedCIDRs = nil
	sg.excludedIPs = nil

	for _, r := range rules {
		_ = sg.addRuleUnsafe(r.Pattern, r.RuleType)
	}

	return nil
}

// AddRule adds an inclusion or exclusion rule.
func (sg *ScopeGuard) AddRule(pattern, ruleType string) error {
	sg.mu.Lock()
	defer sg.mu.Unlock()
	return sg.addRuleUnsafe(pattern, ruleType)
}

func (sg *ScopeGuard) addRuleUnsafe(pattern, ruleType string) error {
	pattern = strings.TrimSpace(pattern)
	isExclude := strings.EqualFold(ruleType, "exclude")

	// Parse CIDR
	if strings.Contains(pattern, "/") {
		_, ipNet, err := net.ParseCIDR(pattern)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrInvalidIP, pattern)
		}
		if isExclude {
			sg.excludedCIDRs = append(sg.excludedCIDRs, ipNet)
		} else {
			sg.includedCIDRs = append(sg.includedCIDRs, ipNet)
		}
		return nil
	}

	// Parse Single IP
	ip := net.ParseIP(pattern)
	if ip == nil {
		ips, err := net.LookupIP(pattern)
		if err != nil || len(ips) == 0 {
			return fmt.Errorf("%w: %s", ErrInvalidIP, pattern)
		}
		ip = ips[0]
	}

	if isExclude {
		sg.excludedIPs = append(sg.excludedIPs, ip)
	} else {
		sg.includedIPs = append(sg.includedIPs, ip)
	}

	return nil
}

// CheckAllowed performs a hard boundary check on target.
// Returns nil if authorized, otherwise returns a scope error and emits EventScopeBlocked.
func (sg *ScopeGuard) CheckAllowed(target string) error {
	sg.mu.RLock()
	bus := sg.bus
	err := sg.checkAllowedLocked(target)
	sg.mu.RUnlock()

	if err != nil && bus != nil {
		bus.Publish(Event{
			Type:    EventScopeBlocked,
			Target:  target,
			Message: err.Error(),
		})
	}
	return err
}

func (sg *ScopeGuard) checkAllowedLocked(target string) error {
	ip := parseOrLookupIP(target)
	if ip == nil {
		return fmt.Errorf("%w: '%s'", ErrInvalidIP, target)
	}

	// 1. Exclusions ALWAYS override.
	for _, excIP := range sg.excludedIPs {
		if excIP.Equal(ip) {
			return fmt.Errorf("%w: matches excluded IP %s", ErrOutOfScope, excIP.String())
		}
	}
	for _, excCIDR := range sg.excludedCIDRs {
		if excCIDR.Contains(ip) {
			return fmt.Errorf("%w: falls within excluded CIDR %s", ErrOutOfScope, excCIDR.String())
		}
	}

	// 2. Inclusion boundaries.
	hasIncludes := len(sg.includedIPs) > 0 || len(sg.includedCIDRs) > 0
	if !hasIncludes {
		if sg.strict {
			return fmt.Errorf("%w: no inclusion boundaries defined and strict mode enabled", ErrNotInScope)
		}
		return nil
	}

	for _, incIP := range sg.includedIPs {
		if incIP.Equal(ip) {
			return nil
		}
	}
	for _, incCIDR := range sg.includedCIDRs {
		if incCIDR.Contains(ip) {
			return nil
		}
	}

	return fmt.Errorf("%w: target %s is not in any authorized CIDR", ErrNotInScope, ip.String())
}

// IsAllowed returns boolean decision for target without side effects.
func (sg *ScopeGuard) IsAllowed(target string) bool {
	sg.mu.RLock()
	defer sg.mu.RUnlock()
	return sg.checkAllowedLocked(target) == nil
}

// Summary returns current scope rules statistics.
func (sg *ScopeGuard) Summary() (includes int, excludes int) {
	sg.mu.RLock()
	defer sg.mu.RUnlock()
	return len(sg.includedCIDRs) + len(sg.includedIPs), len(sg.excludedCIDRs) + len(sg.excludedIPs)
}

func parseOrLookupIP(target string) net.IP {
	clean := strings.TrimSpace(target)
	if host, _, err := net.SplitHostPort(clean); err == nil {
		clean = host
	}

	if ip := net.ParseIP(clean); ip != nil {
		return ip
	}

	addrs, err := net.LookupHost(clean)
	if err == nil && len(addrs) > 0 {
		return net.ParseIP(addrs[0])
	}

	return nil
}
