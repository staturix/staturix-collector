package scoring

import "math"

const ScoringVersion = "v2.0"

// PillarInputs represents the Staturix v2.0 3-pillar orthogonal scorecard (NIST SP 800-55 Rev. 2 / ISO 27004):
// Coverage (30%) + Health (35%) + Enforcement (35%).
type PillarInputs struct {
	Coverage          float64
	Health            float64
	Enforcement       float64
	RiskReduction     float64 // Alias for Enforcement
	AnyControlOffline bool
	RedLineBreached   bool
	RedLineReason     string
}

type ScoreResult struct {
	ScoringVersion string  `json:"scoring_version"`
	CompositeScore float64 `json:"composite_score"`
	Band           string  `json:"band"`
	CapApplied     bool    `json:"cap_applied"`
	CapReason      string  `json:"cap_reason,omitempty"`
}

func ComputeScore(in PillarInputs) ScoreResult {
	enf := in.Enforcement
	if enf == 0 && in.RiskReduction > 0 {
		enf = in.RiskReduction
	}
	raw := 0.30*in.Coverage + 0.35*in.Health + 0.35*enf
	score := math.Round(raw*10) / 10

	res := ScoreResult{ScoringVersion: ScoringVersion, CompositeScore: score}
	if in.AnyControlOffline || in.RedLineBreached {
		if score > 69.0 {
			res.CompositeScore = 69.0
			res.CapApplied = true
			if in.RedLineReason != "" {
				res.CapReason = in.RedLineReason
			} else if in.AnyControlOffline {
				res.CapReason = "Strategic control offline or unavailable (score hard-capped at 69)"
			} else {
				res.CapReason = "Critical enforcement or health red-line breached (score hard-capped at 69)"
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
