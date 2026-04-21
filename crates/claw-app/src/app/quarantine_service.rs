// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_scanner::{
    api::AppConfig,
    domain::{
        QuarantineAuditEntry, QuarantineEntry, QuarantineEntryStatus, QuarantineExportResult,
        QuarantineRescanSnapshot, ScanComparison, ScanReport, ScanTargetReport, UtcTimestamp,
    },
    error::{ClawError, Result},
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn quarantine_scan_target_report(
    report: &ScanTargetReport,
) -> Result<Vec<QuarantineEntry>> {
    quarantine_scan_target_report_with_config(report, &AppConfig::default())
}

pub(crate) fn quarantine_scan_target_report_with_config(
    report: &ScanTargetReport,
    config: &AppConfig,
) -> Result<Vec<QuarantineEntry>> {
    claw_store::api::quarantine_scan_target_report(report, config)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn list_quarantine_entries() -> Result<Vec<QuarantineEntry>> {
    list_quarantine_entries_with_config(&AppConfig::default())
}

pub(crate) fn list_quarantine_entries_with_config(
    config: &AppConfig,
) -> Result<Vec<QuarantineEntry>> {
    claw_store::api::list_quarantine_entries(config)
}

pub(crate) fn list_quarantine_entries_with_filter_with_config(
    status: Option<QuarantineEntryStatus>,
    limit: Option<usize>,
    config: &AppConfig,
) -> Result<Vec<QuarantineEntry>> {
    claw_store::api::list_quarantine_entries_with_filter(status, limit, config)
}

pub(crate) fn list_quarantine_audit_entries_with_config(
    artifact_id: Option<&str>,
    limit: Option<usize>,
    config: &AppConfig,
) -> Result<Vec<QuarantineAuditEntry>> {
    claw_store::api::list_quarantine_audit_entries(artifact_id, limit, config)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn restore_quarantine_entry(
    artifact_id: &str,
    output: Option<&Path>,
) -> Result<PathBuf> {
    restore_quarantine_entry_with_config(artifact_id, output, &AppConfig::default())
}

pub(crate) fn restore_quarantine_entry_with_config(
    artifact_id: &str,
    output: Option<&Path>,
    config: &AppConfig,
) -> Result<PathBuf> {
    claw_store::api::restore_quarantine_entry(artifact_id, output, config)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn export_quarantine_entry(
    artifact_id: &str,
    output: Option<&Path>,
) -> Result<QuarantineExportResult> {
    export_quarantine_entry_with_config(artifact_id, output, &AppConfig::default())
}

pub(crate) fn export_quarantine_entry_with_config(
    artifact_id: &str,
    output: Option<&Path>,
    config: &AppConfig,
) -> Result<QuarantineExportResult> {
    claw_store::api::export_quarantine_entry(artifact_id, output, config)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn delete_quarantine_entry(artifact_id: &str) -> Result<QuarantineEntry> {
    delete_quarantine_entry_with_config(artifact_id, &AppConfig::default())
}

pub(crate) fn delete_quarantine_entry_with_config(
    artifact_id: &str,
    config: &AppConfig,
) -> Result<QuarantineEntry> {
    claw_store::api::delete_quarantine_entry(artifact_id, config)
}

#[allow(dead_code)]
pub(crate) fn rescan_quarantine_entry(artifact_id: &str) -> Result<ScanTargetReport> {
    rescan_quarantine_entry_with_config(artifact_id, &AppConfig::default())
}

pub(crate) fn rescan_quarantine_entry_with_config(
    artifact_id: &str,
    config: &AppConfig,
) -> Result<ScanTargetReport> {
    let entry = claw_store::api::load_quarantine_entry(artifact_id, config)?;
    if entry.status == QuarantineEntryStatus::Deleted {
        return Err(ClawError::QuarantineEntryDeleted(artifact_id.to_owned()));
    }

    let mut report =
        claw_store::api::with_quarantine_entry_artifact(artifact_id, config, |path| {
            claw_scanner::api::scan_file(path, None, config)
        })?;

    rebind_report_to_original_entry(&mut report, &entry);
    report.comparison = Some(build_quarantine_comparison(&entry, &report));

    let rescanned_at = UtcTimestamp::now();
    claw_store::api::update_quarantine_last_rescan(
        artifact_id,
        build_rescan_snapshot(&report, rescanned_at),
        config,
    )?;

    Ok(ScanTargetReport::SingleFile(report))
}

fn rebind_report_to_original_entry(report: &mut ScanReport, entry: &QuarantineEntry) {
    report.file.name = entry.original_name.clone();
    report.file.path = entry.original_path.clone();
    report.file.extension = entry.original_extension.clone();
    report.file.size = entry.original_size;
}

fn build_quarantine_comparison(entry: &QuarantineEntry, report: &ScanReport) -> ScanComparison {
    let current_finding_ids: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect();

    let previous_finding_ids: BTreeSet<&str> = entry
        .detector_snapshot
        .finding_ids
        .iter()
        .map(String::as_str)
        .collect();

    ScanComparison {
        previous_score: entry.total_score,
        previous_verdict: entry.verdict,
        previous_last_seen: entry.stored_at.clone(),
        score_delta: i64::from(report.total_score) - i64::from(entry.total_score),
        verdict_changed: report.verdict != entry.verdict,
        new_findings: current_finding_ids
            .difference(&previous_finding_ids)
            .map(|value| (*value).to_owned())
            .collect(),
        resolved_findings: previous_finding_ids
            .difference(&current_finding_ids)
            .map(|value| (*value).to_owned())
            .collect(),
        new_path_observation: false,
    }
}

fn build_rescan_snapshot(
    report: &ScanReport,
    rescanned_at: UtcTimestamp,
) -> QuarantineRescanSnapshot {
    let mut detector_ids: Vec<String> = report
        .findings
        .iter()
        .map(|finding| finding.detector.clone())
        .collect();

    detector_ids.sort();
    detector_ids.dedup();

    let mut finding_ids: Vec<String> = report
        .findings
        .iter()
        .map(|finding| finding.id.clone())
        .collect();

    finding_ids.sort();
    finding_ids.dedup();

    QuarantineRescanSnapshot {
        rescanned_at,
        verdict: report.verdict,
        total_score: report.total_score,
        detector_ids,
        finding_ids,
    }
}
