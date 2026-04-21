// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YaraValueSource {
    Meta,
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraMatch {
    pub namespace: String,
    pub rule_name: String,
    pub tags: Vec<String>,
    pub matched_patterns: Vec<String>,
    pub severity: Severity,
    pub severity_source: YaraValueSource,
    pub score: u32,
    pub score_source: YaraValueSource,
    pub description: Option<String>,
}
