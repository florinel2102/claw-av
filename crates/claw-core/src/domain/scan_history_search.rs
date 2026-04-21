// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{UtcTimestamp, Verdict};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

fn default_history_search_limit() -> usize {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistorySearchQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_from: Option<UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_to: Option<UtcTimestamp>,
    #[serde(default = "default_history_search_limit")]
    pub limit: usize,
}

impl Default for ScanHistorySearchQuery {
    fn default() -> Self {
        Self {
            path: None,
            sha256: None,
            verdict: None,
            scanned_from: None,
            scanned_to: None,
            limit: default_history_search_limit(),
        }
    }
}
