// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::PreparedArtifact;
use crate::domain::{
    EngineDecisionWeights, FileContext, Finding, SandboxTrace, ScanReport, VerdictThresholds,
};

pub(crate) fn build_report(
    artifact: PreparedArtifact,
    findings: Vec<Finding>,
    sandbox_trace: Option<SandboxTrace>,
    thresholds: &VerdictThresholds,
    decision_weights: &EngineDecisionWeights,
    use_weighted_as_primary: bool,
) -> ScanReport {
    let mut report = ScanReport::from_parts_with_decision_policy(
        artifact.file,
        artifact.sha256,
        findings,
        thresholds,
        decision_weights,
        use_weighted_as_primary,
    );
    report.sandbox_trace = sandbox_trace;
    report
}

pub(crate) fn build_allowlisted_report(
    file: FileContext,
    sha256: String,
    thresholds: &VerdictThresholds,
    decision_weights: &EngineDecisionWeights,
    use_weighted_as_primary: bool,
) -> ScanReport {
    ScanReport::from_parts_with_decision_policy(
        file,
        sha256,
        Vec::new(),
        thresholds,
        decision_weights,
        use_weighted_as_primary,
    )
}
