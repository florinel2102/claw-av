// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{Evidence, Finding, ParseSourceStrategy, Severity};

#[derive(Debug, Clone, Copy)]
pub(crate) struct ParseSourceFindingInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ParseSourcePolicy {
    pub tolerant: ParseSourceFindingInfo,
    pub mixed: Option<ParseSourceFindingInfo>,
}

pub(crate) fn build_parse_source_finding(
    detector_id: &'static str,
    strategy: ParseSourceStrategy,
    policy: ParseSourcePolicy,
    evidence_message: &'static str,
    source_detail_key: &'static str,
    source_label: &'static str,
    details: &[(&'static str, String)],
) -> Option<Finding> {
    let info = match strategy {
        ParseSourceStrategy::Strict => return None,
        ParseSourceStrategy::Tolerant => policy.tolerant,
        ParseSourceStrategy::Mixed => policy.mixed.unwrap_or(policy.tolerant),
    };

    let mut evidence =
        Evidence::heuristic(evidence_message).with_detail(source_detail_key, source_label);
    for (key, value) in details {
        evidence = evidence.with_detail(*key, value.clone());
    }

    Some(
        Finding::new(
            info.id,
            info.title,
            info.severity,
            detector_id,
            info.reason,
            0,
        )
        .with_evidence(vec![evidence]),
    )
}
