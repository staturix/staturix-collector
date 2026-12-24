package scoring

import "testing"

func TestComputeScoreNormal(t *testing.T) {
	res := ComputeScore(PillarInputs{
		Coverage:      88,
		Health:        90,
		Velocity:      80,
		RiskReduction: 84,
	})
	if res.CompositeScore != 86.0 || res.Band != "OPTIMAL" || res.CapApplied {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestComputeScoreCriticalFailureCap(t *testing.T) {
	res := ComputeScore(PillarInputs{
		Coverage:          95,
		Health:            92,
		Velocity:          90,
		RiskReduction:     94,
		AnyControlOffline: true,
	})
	if res.CompositeScore != 69.0 || res.Band != "AT_RISK" || !res.CapApplied {
		t.Fatalf("expected 69.0 cap, got: %+v", res)
	}
}
