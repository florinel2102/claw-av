// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    EngineConfidence, EngineContributionSummary, EngineDecisionWeights, FileContext, Finding,
    SandboxTrace, ScanComparison, ScanDecision, Verdict, VerdictThresholds, WeightedScanDecision,
    YaraNamespaceSummary,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanReport {
    pub file: FileContext,
    pub sha256: String,
    pub findings: Vec<Finding>,
    pub total_score: u32,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engine_confidence: Vec<EngineConfidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engine_contributions: Vec<EngineContributionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighted_decision: Option<WeightedScanDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yara_namespaces: Vec<YaraNamespaceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<ScanComparison>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_trace: Option<SandboxTrace>,
}

impl ScanReport {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_parts(file: FileContext, sha256: String, findings: Vec<Finding>) -> Self {
        Self::from_parts_with_thresholds(file, sha256, findings, &VerdictThresholds::default())
    }

    pub fn from_parts_with_thresholds(
        file: FileContext,
        sha256: String,
        findings: Vec<Finding>,
        thresholds: &VerdictThresholds,
    ) -> Self {
        Self::from_parts_with_decision_weights(
            file,
            sha256,
            findings,
            thresholds,
            &EngineDecisionWeights::default(),
        )
    }

    pub fn from_parts_with_decision_weights(
        file: FileContext,
        sha256: String,
        findings: Vec<Finding>,
        thresholds: &VerdictThresholds,
        decision_weights: &EngineDecisionWeights,
    ) -> Self {
        Self::from_parts_with_decision_policy(
            file,
            sha256,
            findings,
            thresholds,
            decision_weights,
            false,
        )
    }

    pub fn from_parts_with_decision_policy(
        file: FileContext,
        sha256: String,
        findings: Vec<Finding>,
        thresholds: &VerdictThresholds,
        decision_weights: &EngineDecisionWeights,
        use_weighted_as_primary: bool,
    ) -> Self {
        let decision = ScanDecision::from_findings(&findings, thresholds);
        let weighted_decision = if decision_weights.is_default() {
            None
        } else {
            Some(ScanDecision::weighted_from_findings(
                &findings,
                thresholds,
                decision_weights,
            ))
        };
        let (total_score, verdict) = if use_weighted_as_primary {
            weighted_decision
                .as_ref()
                .map(|weighted| (weighted.weighted_score, weighted.weighted_verdict))
                .unwrap_or((decision.total_score, decision.verdict))
        } else {
            (decision.total_score, decision.verdict)
        };
        let engine_confidence = EngineConfidence::derive(&findings);
        let engine_contributions = EngineContributionSummary::derive(&findings);
        let yara_namespaces = YaraNamespaceSummary::derive(&findings);

        Self {
            file,
            sha256,
            findings,
            total_score,
            verdict,
            engine_confidence,
            engine_contributions,
            weighted_decision,
            yara_namespaces,
            comparison: None,
            sandbox_trace: None,
        }
    }
}
