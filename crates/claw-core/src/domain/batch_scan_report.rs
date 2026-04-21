// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    Finding, FindingScope, FindingSemanticRole, ScanIssue, ScanIssueKind, ScanReport, Verdict,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BatchSummary {
    pub total_files: usize,
    pub processed_entries: usize,
    pub clean: usize,
    pub low_risk: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub files_with_findings: usize,
    pub batch_findings: usize,
    pub payload_findings: usize,
    pub container_security_findings: usize,
    pub analysis_obstacles: usize,
    pub coverage_notes: usize,
    pub total_score: u64,
    pub highest_score: u32,
    pub skipped: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchScanReport {
    pub root_path: PathBuf,
    pub recursive: bool,
    pub files: Vec<ScanReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    pub issues: Vec<ScanIssue>,
    pub summary: BatchSummary,
}

impl BatchScanReport {
    pub fn from_parts(
        root_path: PathBuf,
        recursive: bool,
        files: Vec<ScanReport>,
        issues: Vec<ScanIssue>,
    ) -> Self {
        Self::from_parts_with_findings(root_path, recursive, files, Vec::new(), issues)
    }

    pub fn from_parts_with_findings(
        root_path: PathBuf,
        recursive: bool,
        files: Vec<ScanReport>,
        findings: Vec<Finding>,
        issues: Vec<ScanIssue>,
    ) -> Self {
        let summary = BatchSummary::from_reports(&files, &findings, &issues);

        Self {
            root_path,
            recursive,
            files,
            findings,
            issues,
            summary,
        }
    }
}

impl BatchSummary {
    fn from_reports(files: &[ScanReport], findings: &[Finding], issues: &[ScanIssue]) -> Self {
        let mut summary = Self {
            total_files: files.len(),
            processed_entries: files.len().saturating_add(issues.len()),
            batch_findings: findings.len(),
            ..Self::default()
        };

        for report in files {
            if !report.findings.is_empty() {
                summary.files_with_findings += 1;
            }
            summary.payload_findings += report
                .findings
                .iter()
                .filter(|finding| finding.attribution.scope == FindingScope::Payload)
                .count();
            summary.total_score = summary
                .total_score
                .saturating_add(report.total_score as u64);
            summary.highest_score = summary.highest_score.max(report.total_score);

            match report.verdict {
                Verdict::Clean => summary.clean += 1,
                Verdict::LowRisk => summary.low_risk += 1,
                Verdict::Suspicious => summary.suspicious += 1,
                Verdict::Malicious => summary.malicious += 1,
            }
        }

        for finding in findings {
            match finding.semantic_role {
                Some(FindingSemanticRole::SecuritySignal) => {
                    summary.container_security_findings += 1;
                }
                Some(FindingSemanticRole::AnalysisObstacle) => {
                    summary.analysis_obstacles += 1;
                }
                Some(FindingSemanticRole::CoverageNote) => {
                    summary.coverage_notes += 1;
                }
                None => {}
            }
            summary.total_score = summary.total_score.saturating_add(finding.score as u64);
            summary.highest_score = summary.highest_score.max(finding.score);
        }

        for issue in issues {
            match issue.kind {
                ScanIssueKind::Error => summary.errors += 1,
                ScanIssueKind::Skipped => summary.skipped += 1,
            }
        }

        summary
    }
}
