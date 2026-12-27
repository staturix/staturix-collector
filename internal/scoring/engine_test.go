package scoring

import "testing"

func TestComputeScoreNormal(t *testing.T) {
	res := ComputeScore(PillarInputs{
		Coverage:    90,
		Health:      92,
		Enforcement: 88,
	})
	// 0.30*90 + 0.35*92 + 0.35*88 = 27 + 32.2 + 30.8 = 90.0
	if res.ScoringVersion != "v2.0" || res.CompositeScore != 90.0 || res.Band != "OPTIMAL" || res.CapApplied {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestComputeScoreCriticalFailureCap(t *testing.T) {
	res := ComputeScore(PillarInputs{
		Coverage:          95,
		Health:            92,
		Enforcement:       94,
		AnyControlOffline: true,
	})
	if res.CompositeScore != 69.0 || res.Band != "AT_RISK" || !res.CapApplied {
		t.Fatalf("expected 69.0 cap, got: %+v", res)
	}
}
