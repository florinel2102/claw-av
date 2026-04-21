// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<EvidenceDetail>,
}

impl Evidence {
    pub fn heuristic(summary: impl Into<String>) -> Self {
        Self::new(EvidenceKind::Heuristic, summary)
    }

    pub fn signature(summary: impl Into<String>) -> Self {
        Self::new(EvidenceKind::Signature, summary)
    }

    pub fn yara(summary: impl Into<String>) -> Self {
        Self::new(EvidenceKind::Yara, summary)
    }

    pub fn new(kind: EvidenceKind, summary: impl Into<String>) -> Self {
        Self {
            kind,
            summary: summary.into(),
            details: Vec::new(),
        }
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.push(EvidenceDetail::new(key, value));
        self
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Heuristic,
    Signature,
    Yara,
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Heuristic => "HEURISTIC",
            Self::Signature => "SIGNATURE",
            Self::Yara => "YARA",
        };

        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceDetail {
    pub key: String,
    pub value: String,
}

impl EvidenceDetail {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}
