package scoring

import "math"

type PillarInputs struct {
	Coverage          float64
	Health            float64
	Velocity          float64
	RiskReduction     float64
	AnyControlOffline bool
	AuditDriftOver25  bool
}

type ScoreResult struct {
	CompositeScore float64 `json:"composite_score"`
	Band           string  `json:"band"`
	CapApplied     bool    `json:"cap_applied"`
	CapReason      string  `json:"cap_reason,omitempty"`
}

func ComputeScore(in PillarInputs) ScoreResult {
	raw := 0.25*in.Coverage + 0.30*in.Health + 0.20*in.Velocity + 0.25*in.RiskReduction
	score := math.Round(raw*10) / 10

	res := ScoreResult{CompositeScore: score}
	if in.AnyControlOffline || in.AuditDriftOver25 {
		if score > 69.0 {
			res.CompositeScore = 69.0
			res.CapApplied = true
			if in.AnyControlOffline {
				res.CapReason = "Strategic control offline >24h (score capped at 69)"
			} else {
				res.CapReason = ">25% blocking policies drifted to Audit-Only (score capped at 69)"
			}
		}
	}

	switch {
	case res.CompositeScore >= 85:
		res.Band = "OPTIMAL"
	case res.CompositeScore >= 70:
		res.Band = "MANAGED"
	case res.CompositeScore >= 50:
		res.Band = "AT_RISK"
	default:
		res.Band = "CRITICAL"
	}
	return res
}
