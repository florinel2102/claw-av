// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{DetectionEngine, Finding};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineContributionSummary {
    pub engine: DetectionEngine,
    pub finding_count: usize,
    pub total_score: u32,
    pub max_score: u32,
}

impl EngineContributionSummary {
    pub fn derive(findings: &[Finding]) -> Vec<Self> {
        let mut summaries = Vec::new();

        for engine in [
            DetectionEngine::Heuristic,
            DetectionEngine::Signature,
            DetectionEngine::Yara,
        ] {
            let mut finding_count = 0usize;
            let mut total_score = 0u32;
            let mut max_score = 0u32;

            for finding in findings
                .iter()
                .filter(|finding| finding.attribution.engine == engine)
            {
                finding_count += 1;
                total_score = total_score.saturating_add(finding.score);
                max_score = max_score.max(finding.score);
            }

            if finding_count == 0 {
                continue;
            }

            summaries.push(Self {
                engine,
                finding_count,
                total_score,
                max_score,
            });
        }

        summaries.sort_by(|left, right| {
            right
                .total_score
                .cmp(&left.total_score)
                .then_with(|| right.finding_count.cmp(&left.finding_count))
                .then_with(|| engine_rank(left.engine).cmp(&engine_rank(right.engine)))
        });

        summaries
    }
}

fn engine_rank(engine: DetectionEngine) -> u8 {
    match engine {
        DetectionEngine::Heuristic => 0,
        DetectionEngine::Signature => 1,
        DetectionEngine::Yara => 2,
    }
}
