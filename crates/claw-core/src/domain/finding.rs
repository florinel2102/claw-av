// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{Evidence, FindingAttribution, FindingSemanticRole, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub detector: String,
    pub reason: String,
    #[serde(default)]
    pub attribution: FindingAttribution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_role: Option<FindingSemanticRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    pub score: u32,
}

impl Finding {
    pub fn new(
        id: impl Into<String>, //allows to take any type that implements Into<String>
        title: impl Into<String>,
        severity: Severity,
        detector: impl Into<String>,
        reason: impl Into<String>,
        score: u32,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            severity,
            detector: detector.into(),
            reason: reason.into(),
            attribution: FindingAttribution::default(),
            semantic_role: None,
            evidence: Vec::new(),
            score,
        }
    }

    pub fn with_attribution(mut self, attribution: FindingAttribution) -> Self {
        self.attribution = attribution;
        self
    }

    pub fn with_evidence(mut self, evidence: Vec<Evidence>) -> Self {
        self.evidence = evidence;
        self
    }

    pub fn with_semantic_role(mut self, semantic_role: FindingSemanticRole) -> Self {
        self.semantic_role = Some(semantic_role);
        self
    }
}
