// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{EngineDecisionWeights, Finding, Verdict, VerdictThresholds};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanDecision {
    pub total_score: u32,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WeightedScanDecision {
    pub weighted_score: u32,
    pub weighted_verdict: Verdict,
}

impl ScanDecision {
    pub fn from_findings(findings: &[Finding], thresholds: &VerdictThresholds) -> Self {
        let total_score = findings
            .iter()
            .fold(0_u32, |score, finding| score.saturating_add(finding.score));

        Self::from_total_score(total_score, thresholds)
    }

    pub fn from_total_score(total_score: u32, thresholds: &VerdictThresholds) -> Self {
        Self {
            total_score,
            verdict: thresholds.derive_verdict(total_score),
        }
    }

    pub fn weighted_from_findings(
        findings: &[Finding],
        thresholds: &VerdictThresholds,
        weights: &EngineDecisionWeights,
    ) -> WeightedScanDecision {
        let weighted_sum = findings.iter().fold(0.0_f64, |score, finding| {
            let weight = weights.weight_for(finding.attribution.engine);
            score + (finding.score as f64 * weight)
        });

        let weighted_score = normalize_weighted_score(weighted_sum);
        WeightedScanDecision {
            weighted_score,
            weighted_verdict: thresholds.derive_verdict(weighted_score),
        }
    }
}

fn normalize_weighted_score(score: f64) -> u32 {
    if !score.is_finite() || score <= 0.0 {
        return 0;
    }

    if score >= u32::MAX as f64 {
        return u32::MAX;
    }

    score.round() as u32
}

#[cfg(test)]
mod tests {
    use super::ScanDecision;
    use crate::domain::{EngineDecisionWeights, Finding, Severity, Verdict, VerdictThresholds};

    #[test]
    fn derives_decision_from_findings_with_saturating_score() {
        let findings = vec![
            Finding::new("a", "A", Severity::Medium, "tests.a", "synthetic", u32::MAX),
            Finding::new("b", "B", Severity::Low, "tests.b", "synthetic", 10),
        ];

        let decision = ScanDecision::from_findings(&findings, &VerdictThresholds::default());

        assert_eq!(decision.total_score, u32::MAX);
        assert_eq!(decision.verdict, Verdict::Malicious);
    }

    #[test]
    fn derives_decision_from_total_score_thresholds() {
        let decision = ScanDecision::from_total_score(39, &VerdictThresholds::default());

        assert_eq!(decision.total_score, 39);
        assert_eq!(decision.verdict, Verdict::LowRisk);
    }

    #[test]
    fn derives_weighted_decision_from_findings() {
        let findings = vec![
            Finding::new("a", "A", Severity::Medium, "tests.a", "synthetic", 30),
            Finding::new("b", "B", Severity::Critical, "tests.b", "synthetic", 70)
                .with_attribution(crate::domain::FindingAttribution::signature()),
        ];
        let weights = EngineDecisionWeights {
            heuristic: 0.5,
            signature: 1.5,
            yara: 1.0,
        };

        let decision = ScanDecision::weighted_from_findings(
            &findings,
            &VerdictThresholds::default(),
            &weights,
        );

        assert_eq!(decision.weighted_score, 120);
        assert_eq!(decision.weighted_verdict, Verdict::Malicious);
    }

    #[test]
    fn weighted_decision_treats_invalid_weights_as_zero() {
        let findings = vec![
            Finding::new("a", "A", Severity::Medium, "tests.a", "synthetic", 30),
            Finding::new("b", "B", Severity::Low, "tests.b", "synthetic", 10)
                .with_attribution(crate::domain::FindingAttribution::yara()),
        ];
        let weights = EngineDecisionWeights {
            heuristic: f64::NAN,
            signature: 1.0,
            yara: -2.0,
        };

        let decision = ScanDecision::weighted_from_findings(
            &findings,
            &VerdictThresholds::default(),
            &weights,
        );

        assert_eq!(decision.weighted_score, 0);
        assert_eq!(decision.weighted_verdict, Verdict::Clean);
    }
}
