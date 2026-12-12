package engine

import "testing"

func TestSpeedProfiles(t *testing.T) {
	pSafe := GetProfile("ot-safe")
	if pSafe.Workers != 4 || pSafe.Rate != 10.0 {
		t.Fatalf("unexpected ot-safe profile: %+v", pSafe)
	}

	pAdaptive := GetProfile("adaptive")
	if pAdaptive.Name != "adaptive" || pAdaptive.Workers != 32 || pAdaptive.Rate != 100.0 {
		t.Fatalf("unexpected adaptive profile: %+v", pAdaptive)
	}

	pDefault := GetProfile("")
	if pDefault.Name != "adaptive" {
		t.Fatalf("expected default profile to be adaptive, got %s", pDefault.Name)
	}

	pBal := GetProfile("balanced")
	if pBal.Workers != 32 || pBal.Rate != 100.0 {
		t.Fatalf("unexpected balanced profile: %+v", pBal)
	}

	pFast := GetProfile("fast")
	if pFast.Workers != 128 || pFast.Rate != 500.0 {
		t.Fatalf("unexpected fast profile: %+v", pFast)
	}

	if len(AvailableProfiles()) != 4 {
		t.Fatalf("expected 4 profiles, got %d", len(AvailableProfiles()))
	}
}
