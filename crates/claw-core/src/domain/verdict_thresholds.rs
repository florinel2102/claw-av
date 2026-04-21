// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::Verdict;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct VerdictThresholds {
    pub clean_max: u32,
    pub low_risk_max: u32,
    pub suspicious_max: u32,
}

impl Default for VerdictThresholds {
    fn default() -> Self {
        Self {
            clean_max: 19,
            low_risk_max: 39,
            suspicious_max: 69,
        }
    }
}

impl VerdictThresholds {
    pub fn derive_verdict(&self, total_score: u32) -> Verdict {
        if total_score <= self.clean_max {
            Verdict::Clean
        } else if total_score <= self.low_risk_max {
            Verdict::LowRisk
        } else if total_score <= self.suspicious_max {
            Verdict::Suspicious
        } else {
            Verdict::Malicious
        }
    }
}
