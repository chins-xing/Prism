package prism

import "math"

const secondsPerDay = 86400.0

// TransmissionFloor is the minimum fraction of the base transmission kept for
// any source host (residual risk): even a fully compliant host can carry
// residual risk, so propagation never drops to zero.
const TransmissionFloor = 0.1

// WeightedTransmission scales the base risk-transmission coefficient by the
// source host's risk level (M2, audit P1-1/T9/T10):
//
//	riskFactor = (100 − sourceSSAM) / 100   ∈ [0,1]
//	transmission = base × (floor + (1−floor) × riskFactor)
//
// A high-risk source (low SSAM) propagates close to the full base coefficient;
// a low-risk source is attenuated toward the floor. This gives risk-focused
// propagation (critical nodes amplify) while suppressing noise from
// low-risk nodes. It is a pure function so the algorithm library stays
// independently testable.
func WeightedTransmission(base, sourceSSAM float64) float64 {
	if base <= 0 {
		return 0
	}
	riskFactor := externalRisk(sourceSSAM)
	if riskFactor < 0 {
		riskFactor = 0
	}
	if riskFactor > 1 {
		riskFactor = 1
	}
	return base * (TransmissionFloor + (1.0-TransmissionFloor)*riskFactor)
}

// ----------------------------------------------------------
// Core Layer — Deterministic Evaluation
// ----------------------------------------------------------

func externalRisk(ssamScore float64) float64 {
	return (100.0 - ssamScore) / 100.0
}

func computeSpillover(upstreamERisk float64, transmission float64, criticality float64) float64 {
	_ = criticality // 公式（SRD 白皮书 §14.2）不含 criticality；字段保留用于兼容输入
	return upstreamERisk * transmission
}

// computePropagatedRisk calculates aggregated upstream propagation risk.
// Supports "rss" (root-sum-square, default), "max" (worst source), "linear" (sum).
func computePropagatedRisk(incomingEdges []EdgeState, allNodes map[string]*NodeState, mode string) float64 {
	switch mode {
	case "max":
		maxSpill := 0.0
		for _, e := range incomingEdges {
			upstream, ok := allNodes[e.Source]
			if !ok {
				continue
			}
			spill := computeSpillover(externalRisk(upstream.SSAMScore), e.RiskTransmission, upstream.Criticality)
			if spill > maxSpill {
				maxSpill = spill
			}
		}
		return maxSpill
	case "linear":
		sum := 0.0
		for _, e := range incomingEdges {
			upstream, ok := allNodes[e.Source]
			if !ok {
				continue
			}
			sum += computeSpillover(externalRisk(upstream.SSAMScore), e.RiskTransmission, upstream.Criticality)
		}
		return math.Min(1.0, sum)
	default: // "rss"
		return computePropagatedRiskRSS(incomingEdges, allNodes)
	}
}

func computePropagatedRiskRSS(incomingEdges []EdgeState, allNodes map[string]*NodeState) float64 {
	sumSquares := 0.0
	for _, e := range incomingEdges {
		upstream, ok := allNodes[e.Source]
		if !ok {
			continue
		}
		erisk := externalRisk(upstream.SSAMScore)
		spill := computeSpillover(erisk, e.RiskTransmission, upstream.Criticality)
		sumSquares += spill * spill
	}
	return math.Min(1.0, math.Sqrt(sumSquares))
}

// failureConfidence maps a CheckFailure's confidence to its effective weight:
// 0/unspecified → 1.0 (legacy: counts in full); otherwise clamped to [0,1].
func failureConfidence(f CheckFailure) float64 {
	c := f.Confidence
	if c <= 0 {
		return 1.0
	}
	if c > 1 {
		return 1.0
	}
	return c
}

// computeDebtRaw returns the un-normalized total security debt across all
// failures, with each failure's contribution scaled by its intelligence
// confidence (design §2.5): a half-trusted failure accumulates half the debt
// of a fully trusted one, so low-confidence noise cannot drive the collapse
// detector. With all confidences 1 (or 0/unspecified) this is the legacy sum.
func computeDebtRaw(failures []CheckFailure, alpha float64, nowUnix int64) float64 {
	if len(failures) == 0 {
		return 0.0
	}
	total := 0.0
	for _, f := range failures {
		elapsedDays := float64(nowUnix-f.FailUnix) / secondsPerDay
		if elapsedDays < 0 {
			elapsedDays = 0
		}
		delta := math.Abs(f.Delta) * failureConfidence(f)
		total += delta * math.Pow(elapsedDays, alpha)
	}
	return total
}

// effectiveFailureCount is the confidence-weighted failure count used for the
// collapse detector: Σ failureConfidence over all failures. Only failures with
// meaningful confidence count toward the 2+ concurrency threshold.
func effectiveFailureCount(failures []CheckFailure) float64 {
	n := 0.0
	for _, f := range failures {
		n += failureConfidence(f)
	}
	return n
}

// computeCollapseModifier captures multi-debt collapse: when several key checks
// fail concurrently, the trust collapse is super-linear.
// Single-failure debt is already handled by the debt penalty; collapse only
// activates when the confidence-weighted failure count is >= 2.
// Formula: min(1, (sum_debt / (norm * cap))^beta) where beta > 1, n >= 2.
func computeCollapseModifier(debtRaw float64, nFailures float64, cfg PrismConfig) float64 {
	if nFailures < 2 || debtRaw <= 0 {
		return 0.0
	}
	// 公式（SRD 白皮书 §14.6）：分母不随并发失败数缩放；nFailures >= 2
	// 是单独的门控条件（工程实现白皮书与可信度设计）。
	denom := cfg.DebtNormDays * cfg.DebtCap
	if denom <= 0 {
		return 0.0
	}
	ratio := debtRaw / denom
	mod := math.Pow(ratio, cfg.CollapseBeta)
	return math.Min(1.0, mod)
}

// ComputeRiskVelocity calculates the daily score delta between two snapshots.
// Negative return means the score is degrading.
// Returns 0 if prior snapshot is absent or invalid.
// 无历史快照时的一日估计由 ComputeDynamicScore 负责（见 estimateRiskVelocity）。
func ComputeRiskVelocity(currentScore float64, prior *RiskSnapshot, nowUnix int64) float64 {
	if prior == nil {
		return 0.0
	}
	deltaDays := float64(nowUnix-prior.Timestamp) / secondsPerDay
	if deltaDays <= 0 {
		return 0.0
	}
	return (currentScore - prior.PrismScore) / deltaDays
}

// composeDynamicScore 组合乘性评分并施加 floor 与 100 上限（不含 CollapseModifier）。
func composeDynamicScore(ssam, propPenalty, debtPenalty, scoreFloor float64) float64 {
	score := ssam * (1.0 - propPenalty) * (1.0 - debtPenalty)
	floor := ssam * scoreFloor
	score = math.Max(floor, score)
	return math.Min(100.0, score)
}

// estimateRiskVelocity 在无历史快照时做一日前向估计：
// 明日原始传播 = 今日原始值 + rate，限到 [0,1] 后施加 PropCap；
// 明日债务只计 FailUnix <= nowUnix，年龄为 (now-FailUnix)/秒+1 天；
// 复用 composeDynamicScore 得到明日分，减去今日未舍入分，四舍五入 4 位。
// 分母 <= 0 或非有限、以及速度结果非有限时返回 0。
func estimateRiskVelocity(node *NodeState, cfg PrismConfig, nowUnix int64, propRiskRaw, todayScore float64) float64 {
	if propRiskRaw < 0 {
		propRiskRaw = 0
	} else if propRiskRaw > 1 {
		propRiskRaw = 1
	}
	rate := node.PropagatedRiskRate
	if math.IsNaN(rate) || math.IsInf(rate, 0) {
		rate = 0
	}
	tomorrowPropRaw := propRiskRaw + rate
	if tomorrowPropRaw < 0 {
		tomorrowPropRaw = 0
	} else if tomorrowPropRaw > 1 {
		tomorrowPropRaw = 1
	}
	tomorrowPropPenalty := math.Min(cfg.PropCap, tomorrowPropRaw)

	tomorrowDebtRaw := 0.0
	for _, f := range node.FailedChecks {
		if f.FailUnix > nowUnix {
			continue
		}
		ageDays := (float64(nowUnix)-float64(f.FailUnix))/secondsPerDay + 1
		if ageDays <= 0 || math.IsNaN(ageDays) || math.IsInf(ageDays, 0) {
			continue
		}
		tomorrowDebtRaw += math.Abs(f.Delta) * failureConfidence(f) * math.Pow(ageDays, cfg.DebtAlpha)
	}
	if cfg.DebtNormDays <= 0 || math.IsNaN(cfg.DebtNormDays) || math.IsInf(cfg.DebtNormDays, 0) {
		return 0
	}
	tomorrowDebtPenalty := math.Min(cfg.DebtCap, tomorrowDebtRaw/cfg.DebtNormDays)

	tomorrowScore := composeDynamicScore(node.SSAMScore, tomorrowPropPenalty, tomorrowDebtPenalty, cfg.ScoreFloor)
	velocity := math.Round((tomorrowScore-todayScore)*1e4) / 1e4
	if math.IsNaN(velocity) || math.IsInf(velocity, 0) {
		return 0
	}
	return velocity
}

// ComputeDynamicScore is the Core Layer entry point.
// It takes a node's SSAM score, its failed-check timeline, and incoming edges,
// then returns an orthogonally-decomposed raw risk report.
func ComputeDynamicScore(
	node *NodeState,
	incomingEdges []EdgeState,
	allNodes map[string]*NodeState,
	cfg PrismConfig,
	nowUnix int64,
) AssetRiskResult {
	// Propagation (orthogonal — depends only on upstream nodes)
	propRiskRaw := computePropagatedRisk(incomingEdges, allNodes, cfg.AggregationMode)
	propPenalty := math.Min(cfg.PropCap, propRiskRaw)

	// Debt (orthogonal — depends only on time × delta, confidence-weighted)
	debtRaw := computeDebtRaw(node.FailedChecks, cfg.DebtAlpha, nowUnix)
	debtPenalty := math.Min(cfg.DebtCap, debtRaw/cfg.DebtNormDays)

	// Collapse modifier (orthogonal — depends only on multi-debt concurrency,
	// counted on confidence-weighted failures)
	effFailures := effectiveFailureCount(node.FailedChecks)
	collapseMod := computeCollapseModifier(debtRaw, effFailures, cfg)

	// Orthogonal dynamic score（SRD 白皮书 §14.4：不含 CollapseModifier 因子；
	// CollapseModifier 作为独立输出保留）。
	prismScore := composeDynamicScore(node.SSAMScore, propPenalty, debtPenalty, cfg.ScoreFloor)

	riskVelocity := estimateRiskVelocity(node, cfg, nowUnix, propRiskRaw, prismScore)

	return AssetRiskResult{
		HostID:            node.HostID,
		SsamScore:         node.SSAMScore,
		PrismScore:        math.Round(prismScore*100) / 100,
		ExternalRisk:      math.Round(externalRisk(node.SSAMScore)*10000) / 10000,
		PropagatedRisk:    math.Round(propRiskRaw*10000) / 10000,
		PropPenalty:       math.Round(propPenalty*10000) / 10000,
		DebtRaw:           math.Round(debtRaw*100) / 100,
		DebtPenalty:       math.Round(debtPenalty*10000) / 10000,
		CollapseModifier:  math.Round(collapseMod*10000) / 10000,
		RiskVelocity:      riskVelocity,
		Confidence:        nodeConfidence(node),
		EffectiveFailures: math.Round(effFailures*1000) / 1000,
	}
}

// nodeConfidence normalizes NodeState.Confidence: 0/unspecified → 1.0.
func nodeConfidence(node *NodeState) float64 {
	if node == nil {
		return 1.0
	}
	return normalizeNodeConfidence(node.Confidence)
}

// normalizeNodeConfidence maps a node-level confidence into [0,1]; values
// <=0 (unspecified) and >1 behave as full trust (legacy).
func normalizeNodeConfidence(c float64) float64 {
	if c <= 0 {
		return 1.0
	}
	if c > 1 {
		return 1.0
	}
	return c
}
