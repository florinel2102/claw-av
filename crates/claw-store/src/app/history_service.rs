// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::config::AppConfig,
    domain::{ScanComparison, ScanReport, ScanTargetReport},
    error::Result,
    sqlite::repos::history_repo::SqliteHistoryRepository,
};
use std::collections::BTreeSet;
use std::path::Path;

pub(crate) fn attach_history_comparison_with_config(
    report: &mut ScanTargetReport,
    config: &AppConfig,
) -> Result<()> {
    let repository = SqliteHistoryRepository::open(config)?;

    match report {
        ScanTargetReport::SingleFile(file_report) => {
            attach_file_history_comparison(file_report, &repository)?;
        }
        ScanTargetReport::Directory(batch_report) => {
            for file_report in &mut batch_report.files {
                attach_file_history_comparison(file_report, &repository)?;
            }
        }
    }

    Ok(())
}

pub(crate) fn record_scan_target_report_with_config(
    report: &ScanTargetReport,
    target_path: &Path,
    recursive: bool,
    config: &AppConfig,
) -> Result<()> {
    let mut repository = SqliteHistoryRepository::open(config)?;
    repository.record_scan_target_report(report, target_path, recursive)
}

fn attach_file_history_comparison(
    report: &mut ScanReport,
    repository: &SqliteHistoryRepository,
) -> Result<()> {
    let Some(previous) = repository.load_hash_entry(&report.sha256)? else {
        report.comparison = None;
        return Ok(());
    };

    let current_finding_ids: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect();

    let previous_finding_ids: BTreeSet<&str> = previous
        .latest_finding_ids
        .iter()
        .map(String::as_str)
        .collect();

    let new_findings = current_finding_ids
        .difference(&previous_finding_ids)
        .map(|value| (*value).to_owned())
        .collect();

    let resolved_findings = previous_finding_ids
        .difference(&current_finding_ids)
        .map(|value| (*value).to_owned())
        .collect();

    let new_path_observation = !previous
        .path_history
        .iter()
        .any(|record| record.path == report.file.path);

    report.comparison = Some(ScanComparison {
        previous_score: previous.latest_score,
        previous_verdict: previous.latest_verdict,
        previous_last_seen: previous.last_seen,
        score_delta: i64::from(report.total_score) - i64::from(previous.latest_score),
        verdict_changed: report.verdict != previous.latest_verdict,
        new_findings,
        resolved_findings,
        new_path_observation,
    });

    Ok(())
}
