// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::shared::{ensure_entry_is_accessible, load_entry};
use crate::{
    app::config::AppConfig,
    domain::{
        QuarantineDetectorSnapshot, QuarantineEntry, QuarantineEntryStatus,
        QuarantineRescanSnapshot, ScanReport, ScanTargetReport, Verdict,
    },
    error::Result,
    infra::quarantine,
    sqlite::repos::quarantine_repo::SqliteQuarantineRepository,
};
use claw_core::domain::Finding;
use claw_formats::archive;
use std::{
    fs,
    path::{Path, PathBuf},
};
use tracing::{debug, info, warn};

pub(crate) fn quarantine_scan_target_report_with_config(
    report: &ScanTargetReport,
    config: &AppConfig,
) -> Result<Vec<QuarantineEntry>> {
    debug!("evaluating scan target report for quarantine");

    match report {
        ScanTargetReport::SingleFile(file_report) => quarantine_file_report(file_report, config),
        ScanTargetReport::Directory(batch_report) => {
            let mut entries = Vec::new();

            for file_report in &batch_report.files {
                entries.extend(quarantine_file_report(file_report, config)?);
            }

            Ok(entries)
        }
    }
}

pub(crate) fn restore_quarantine_entry_with_config(
    artifact_id: &str,
    output: Option<&Path>,
    config: &AppConfig,
) -> Result<PathBuf> {
    info!(artifact_id, output = ?output, "restoring quarantined artifact");

    let mut repository = SqliteQuarantineRepository::open(config)?;
    let entry = load_entry(&repository, artifact_id)?;

    ensure_entry_is_accessible(&entry, artifact_id)?;

    let restored_path = quarantine::restore_artifact_copy(&entry, output)?;
    let detail = format!("restored_path={}", restored_path.display());
    finalize_restore(&restored_path, || {
        repository.mark_restored(
            artifact_id,
            &crate::domain::UtcTimestamp::now(),
            Some(detail.as_str()),
        )
    })?;

    Ok(restored_path)
}

pub(crate) fn delete_quarantine_entry_with_config(
    artifact_id: &str,
    config: &AppConfig,
) -> Result<QuarantineEntry> {
    info!(artifact_id, "deleting quarantined artifact");

    let mut repository = SqliteQuarantineRepository::open(config)?;
    let entry = load_entry(&repository, artifact_id)?;

    if entry.status == QuarantineEntryStatus::Deleted {
        return Ok(entry);
    }

    ensure_entry_is_accessible(&entry, artifact_id)?;
    let detail = format!("quarantined_path={}", entry.quarantined_path.display());
    finalize_deletion(&entry, || {
        repository.mark_deleted(
            artifact_id,
            &crate::domain::UtcTimestamp::now(),
            Some(detail.as_str()),
        )
    })
}

pub(crate) fn update_quarantine_last_rescan_with_config(
    artifact_id: &str,
    last_rescan: QuarantineRescanSnapshot,
    config: &AppConfig,
) -> Result<QuarantineEntry> {
    let mut repository = SqliteQuarantineRepository::open(config)?;
    repository.update_last_rescan(artifact_id, &last_rescan)
}

fn quarantine_file_report(report: &ScanReport, config: &AppConfig) -> Result<Vec<QuarantineEntry>> {
    if !should_quarantine(report.verdict) {
        debug!(
            path = %report.file.path.display(),
            verdict = %report.verdict,
            "skipping quarantine for non-actionable verdict"
        );
        return Ok(Vec::new());
    }

    if archive::is_nested_path(&report.file.path) && !report.file.path.is_file() {
        debug!(
            path = %report.file.path.display(),
            verdict = %report.verdict,
            "skipping quarantine for virtual archive entry"
        );
        return Ok(Vec::new());
    }

    info!(
        path = %report.file.path.display(),
        verdict = %report.verdict,
        total_score = report.total_score,
        "storing scan report in quarantine"
    );

    let root = quarantine::quarantine_root(config)?;
    quarantine::ensure_layout(&root)?;

    let artifact_id = quarantine::allocate_artifact_id(&root, &report.sha256)?;
    let quarantined_path = quarantine::store_artifact_copy(
        &root,
        &artifact_id,
        &report.file.path,
        &report.sha256,
        report.file.extension.as_deref(),
    )?;

    let entry = QuarantineEntry {
        artifact_id,
        status: QuarantineEntryStatus::Active,
        original_path: report.file.path.clone(),
        original_name: report.file.name.clone(),
        original_extension: report.file.extension.clone(),
        original_size: report.file.size,
        quarantined_path,
        sha256: report.sha256.clone(),
        stored_at: crate::domain::UtcTimestamp::now(),
        restored_at: None,
        deleted_at: None,
        total_score: report.total_score,
        verdict: report.verdict,
        detector_snapshot: build_detector_snapshot(report),
        last_rescan: None,
        findings: report.findings.clone(),
    };

    let mut repository = SqliteQuarantineRepository::open(config)?;
    if let Err(error) = repository.insert_entry(&entry) {
        let _ = quarantine::remove_artifact_copy(&entry);
        return Err(error);
    }

    Ok(vec![entry])
}

fn should_quarantine(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Suspicious | Verdict::Malicious)
}

pub(crate) fn get_unique_values<F>(report: &ScanReport, scan: F) -> Vec<String>
where
    F: FnMut(&Finding) -> String,
{
    let mut detector_ids: Vec<String> = report.findings.iter().map(scan).collect();

    detector_ids.sort();
    detector_ids.dedup();

    return detector_ids;
}

fn build_detector_snapshot(report: &ScanReport) -> QuarantineDetectorSnapshot {
    let detector_ids = get_unique_values(report, |scan| scan.detector.clone());
    let finding_ids = get_unique_values(report, |scan| scan.id.clone());

    QuarantineDetectorSnapshot {
        finding_count: report.findings.len(),
        detector_ids,
        finding_ids,
    }
}

pub(crate) fn finalize_restore<T, F>(restored_path: &Path, update_entry: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    match update_entry() {
        Ok(value) => Ok(value),
        Err(error) => {
            if let Err(cleanup_error) = rollback_restored_file(restored_path) {
                warn!(
                    path = %restored_path.display(),
                    error = %cleanup_error,
                    "failed to roll back restored file after database update failure"
                );
            }
            Err(error)
        }
    }
}

pub(crate) fn finalize_deletion<T, F>(entry: &QuarantineEntry, update_entry: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    let prepared_deletion = quarantine::prepare_artifact_deletion(entry)?;
    match update_entry() {
        Ok(value) => {
            prepared_deletion.commit()?;
            Ok(value)
        }
        Err(error) => {
            if let Err(rollback_error) = prepared_deletion.rollback() {
                warn!(
                    artifact_id = %entry.artifact_id,
                    path = %entry.quarantined_path.display(),
                    error = %rollback_error,
                    "failed to roll back staged quarantine deletion after database update failure"
                );
            }
            Err(error)
        }
    }
}

fn rollback_restored_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }

    fs::remove_file(path).map_err(|source| crate::ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}
