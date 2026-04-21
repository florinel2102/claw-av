// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{UtcTimestamp, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanComparison {
    pub previous_score: u32,
    pub previous_verdict: Verdict,
    pub previous_last_seen: UtcTimestamp,
    pub score_delta: i64,
    pub verdict_changed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_findings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_findings: Vec<String>,
    pub new_path_observation: bool,
}

impl ScanComparison {
    pub fn has_changes(&self) -> bool {
        self.verdict_changed
            || self.score_delta != 0
            || !self.new_findings.is_empty()
            || !self.resolved_findings.is_empty()
            || self.new_path_observation
    }
}
