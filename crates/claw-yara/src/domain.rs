// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesValidationLevel {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesValidationIssue {
    pub level: RulesValidationLevel,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesValidationReport {
    pub root_path: String,
    pub files_checked: usize,
    pub rules_found: usize,
    pub namespaces: Vec<String>,
    pub issues: Vec<RulesValidationIssue>,
}

impl RulesValidationReport {
    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.level == RulesValidationLevel::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.level == RulesValidationLevel::Warning)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }
}
