// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{DetectionEngine, EvidenceKind, Finding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct YaraNamespaceSummary {
    pub namespace: String,
    pub match_count: usize,
    pub max_score: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scan_inputs: Vec<String>,
}

impl YaraNamespaceSummary {
    pub fn derive(findings: &[Finding]) -> Vec<Self> {
        let mut summaries = BTreeMap::<String, NamespaceSummaryState>::new();

        for finding in findings {
            if finding.attribution.engine != DetectionEngine::Yara {
                continue;
            }

            let Some((namespace, rule_name, scan_inputs)) = extract_yara_summary_fields(finding)
            else {
                continue;
            };

            let summary = summaries
                .entry(namespace)
                .or_insert_with(NamespaceSummaryState::default);
            summary.match_count += 1;
            summary.max_score = summary.max_score.max(finding.score);
            summary.rule_names.insert(rule_name);
            summary.scan_inputs.extend(scan_inputs);
        }

        summaries
            .into_iter()
            .map(|(namespace, summary)| Self {
                namespace,
                match_count: summary.match_count,
                max_score: summary.max_score,
                rule_names: summary.rule_names.into_iter().collect(),
                scan_inputs: summary.scan_inputs.into_iter().collect(),
            })
            .collect()
    }
}

#[derive(Debug, Default)]
struct NamespaceSummaryState {
    match_count: usize,
    max_score: u32,
    rule_names: BTreeSet<String>,
    scan_inputs: BTreeSet<String>,
}

fn extract_yara_summary_fields(finding: &Finding) -> Option<(String, String, Vec<String>)> {
    let evidence = finding
        .evidence
        .iter()
        .find(|evidence| evidence.kind == EvidenceKind::Yara)?;

    let namespace = evidence
        .details
        .iter()
        .find(|detail| detail.key == "namespace")
        .map(|detail| detail.value.clone())?;
    let rule_name = evidence
        .details
        .iter()
        .find(|detail| detail.key == "rule_name")
        .map(|detail| detail.value.clone())?;
    let scan_inputs = evidence
        .details
        .iter()
        .find(|detail| detail.key == "scan_inputs")
        .map(|detail| {
            detail
                .value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Some((namespace, rule_name, scan_inputs))
}
