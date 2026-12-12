package engine

import (
	"strings"
	"time"
)

// SpeedProfile defines deterministic operational pacing and concurrency boundaries.
type SpeedProfile struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Workers     int           `json:"workers"`
	Rate        float64       `json:"rate"` // tokens per second
	Timeout     time.Duration `json:"timeout"`
}

var (
	// ProfileOTSafe is the safety-first profile for sensitive PLCs and RTUs.
	ProfileOTSafe = SpeedProfile{
		Name:        "ot-safe",
		Description: "Conservative concurrency & pacing for fragile industrial OT/ICS networks",
		Workers:     4,
		Rate:        10.0,
		Timeout:     5 * time.Second,
	}

	// ProfileAdaptive starts at balanced IT speed and throttles per-target to ot-safe on OT detection.
	ProfileAdaptive = SpeedProfile{
		Name:        "adaptive",
		Description: "Default for mixed IT/OT networks: starts balanced, auto-throttles per target to ot-safe on OT signals",
		Workers:     32,
		Rate:        100.0,
		Timeout:     2 * time.Second,
	}

	// ProfileBalanced is suitable for enterprise OT/IT boundary routers and modern controllers.
	ProfileBalanced = SpeedProfile{
		Name:        "balanced",
		Description: "Moderate concurrency for mixed enterprise IT and modern OT environments",
		Workers:     32,
		Rate:        100.0,
		Timeout:     2 * time.Second,
	}

	// ProfileFast is for high-throughput assessments in isolated labs and data center infrastructure.
	ProfileFast = SpeedProfile{
		Name:        "fast",
		Description: "High-throughput concurrency for lab environments and robust IT segments",
		Workers:     128,
		Rate:        500.0,
		Timeout:     1 * time.Second,
	}
)

// AvailableProfiles returns a list of all built-in speed presets.
func AvailableProfiles() []SpeedProfile {
	return []SpeedProfile{ProfileAdaptive, ProfileOTSafe, ProfileBalanced, ProfileFast}
}

// GetProfile resolves a profile by name. Defaults to ProfileAdaptive for mixed networks.
func GetProfile(name string) SpeedProfile {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ot-safe", "otsafe", "safe":
		return ProfileOTSafe
	case "balanced":
		return ProfileBalanced
	case "fast":
		return ProfileFast
	case "adaptive", "":
		return ProfileAdaptive
	default:
		return ProfileAdaptive
	}
}
