// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{Finding, ScanIssue, ScanReport};

#[derive(Debug, Default)]
pub(crate) struct TargetScanOutput {
    pub files: Vec<ScanReport>,
    pub findings: Vec<Finding>,
    pub issues: Vec<ScanIssue>,
}

impl TargetScanOutput {
    pub(crate) fn single(report: ScanReport) -> Self {
        Self {
            files: vec![report],
            findings: Vec::new(),
            issues: Vec::new(),
        }
    }
}
