// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::DetectionEngine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct EngineDecisionWeights {
    pub heuristic: f64,
    pub signature: f64,
    pub yara: f64,
}

impl Default for EngineDecisionWeights {
    fn default() -> Self {
        Self {
            heuristic: 1.0,
            signature: 1.0,
            yara: 1.0,
        }
    }
}

impl EngineDecisionWeights {
    pub fn weight_for(&self, engine: DetectionEngine) -> f64 {
        let raw = match engine {
            DetectionEngine::Heuristic => self.heuristic,
            DetectionEngine::Signature => self.signature,
            DetectionEngine::Yara => self.yara,
        };
        normalize_weight(raw)
    }

    pub fn is_default(&self) -> bool {
        approx_eq(self.weight_for(DetectionEngine::Heuristic), 1.0)
            && approx_eq(self.weight_for(DetectionEngine::Signature), 1.0)
            && approx_eq(self.weight_for(DetectionEngine::Yara), 1.0)
    }
}

fn normalize_weight(weight: f64) -> f64 {
    if !weight.is_finite() || weight < 0.0 {
        return 0.0;
    }

    weight
}

fn approx_eq(left: f64, right: f64) -> bool {
    (left - right).abs() < 1e-9
}
