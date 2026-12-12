package ui

import (
	"strings"
	"testing"
)

func TestRenderBannerAndStatusBar(t *testing.T) {
	banner := RenderBanner()
	if !strings.Contains(banner, "FALCON") || !strings.Contains(banner, "v4.0.0") {
		t.Fatalf("banner missing expected brand/version: %s", banner)
	}

	bar := RenderStatusBar(StatusInfo{
		Workspace:     "default",
		ScopeIncludes: 1,
		ScopeExcludes: 0,
		TargetCount:   4,
		RuleCount:     8,
		DBPath:        `.falcon\workspaces\default\falcon.db`,
		ProfileName:   "adaptive",
		Concurrency:   32,
		RateLimit:     100,
	})
	if !strings.Contains(bar, "Workspace") || !strings.Contains(bar, "default") || !strings.Contains(bar, "8 embedded") {
		t.Fatalf("status bar missing expected telemetry fields: %s", bar)
	}
	if len(strings.Split(strings.TrimSpace(bar), "\n")) != 5 {
		t.Fatalf("expected 5-line rounded telemetry card, got:\n%s", bar)
	}
}
