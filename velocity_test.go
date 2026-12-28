package prism

import (
	"math"
	"testing"
)

func TestVelocityWithDebtOnly(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DebtAlpha = 1
	cfg.DebtNormDays = 100
	now := int64(86400)

	for _, tc := range []struct {
		rate float64
		vel  float64
	}{
		{0, -4},
		{0.1, -11.6},
		{math.NaN(), -4},
	} {
		node := &NodeState{
			SSAMScore: 80,
			FailedChecks: []CheckFailure{
				{FailUnix: now, Delta: -10, Confidence: .5},
				{FailUnix: now + 60, Delta: -30},
			},
			PropagatedRiskRate: tc.rate,
		}
		got := ComputeDynamicScore(node, nil, nil, cfg, now)
		if got.PrismScore != 80 {
			t.Fatalf("rate=%v: PrismScore=%v, want 80", tc.rate, got.PrismScore)
		}
		if got.RiskVelocity != tc.vel {
			t.Fatalf("rate=%v: RiskVelocity=%v, want %v", tc.rate, got.RiskVelocity, tc.vel)
		}
	}
}

func TestVelocityWithPropagatedRisk(t *testing.T) {
	cfg := DefaultConfig()
	now := int64(86400)
	edges := []EdgeState{{Source: "src", RiskTransmission: 1}}

	for _, tc := range []struct {
		rate float64
		vel  float64
	}{
		{-0.1, 0},
		{-0.4, 12},
	} {
		node := &NodeState{
			SSAMScore:          80,
			PropagatedRiskRate: tc.rate,
		}
		allNodes := map[string]*NodeState{"src": {SSAMScore: 50}}
		got := ComputeDynamicScore(node, edges, allNodes, cfg, now)
		if got.PrismScore != 60 {
			t.Fatalf("rate=%v: PrismScore=%v, want 60", tc.rate, got.PrismScore)
		}
		if got.RiskVelocity != tc.vel {
			t.Fatalf("rate=%v: RiskVelocity=%v, want %v", tc.rate, got.RiskVelocity, tc.vel)
		}
	}
}
