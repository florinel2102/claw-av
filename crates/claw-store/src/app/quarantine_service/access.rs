// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::shared::{load_accessible_entry, materialized_file_name};
use crate::{
    app::config::AppConfig,
    domain::{
        QuarantineAuditAction, QuarantineAuditEntry, QuarantineEntry, QuarantineEntryStatus,
        QuarantineExportResult, UtcTimestamp,
    },
    error::Result,
    infra::quarantine,
    sqlite::repos::quarantine_repo::SqliteQuarantineRepository,
};
use std::path::Path;
use tempfile::Builder;
use tracing::{debug, info};

pub(crate) fn list_quarantine_entries_with_config(
    config: &AppConfig,
) -> Result<Vec<QuarantineEntry>> {
    list_quarantine_entries_with_filter_with_config(None, None, config)
}

pub(crate) fn list_quarantine_entries_with_filter_with_config(
    status: Option<QuarantineEntryStatus>,
    limit: Option<usize>,
    config: &AppConfig,
) -> Result<Vec<QuarantineEntry>> {
    debug!(quarantine_path = %config.quarantine.path.display(), "listing quarantine entries");

    let repository = SqliteQuarantineRepository::open(config)?;
    let entries = repository.list_entries_with_filter(status, limit)?;

    for entry in &entries {
        quarantine::verify_entry_integrity(entry)?;
    }
    Ok(entries)
}

pub(crate) fn load_quarantine_counts_with_config(
    config: &AppConfig,
) -> Result<crate::api::QuarantineCounts> {
    let repository = SqliteQuarantineRepository::open(config)?;
    repository.load_counts()
}

pub(crate) fn export_quarantine_entry_with_config(
    artifact_id: &str,
    output: Option<&Path>,
    config: &AppConfig,
) -> Result<QuarantineExportResult> {
    info!(artifact_id, output = ?output, "exporting quarantined artifact");

    let repository = SqliteQuarantineRepository::open(config)?;
    let entry = load_accessible_entry(&repository, artifact_id)?;
    let root = quarantine::quarantine_root(config)?;
    let result = quarantine::export_artifact(&entry, output, &root)?;
    let detail = Some(format!(
        "export_directory={} artifact_path={} manifest_path={}",
        result.export_directory.display(),
        result.artifact_path.display(),
        result.manifest_path.display()
    ));
    repository.append_audit_entry(
        artifact_id,
        QuarantineAuditAction::Exported,
        &UtcTimestamp::now(),
        detail.as_deref(),
    )?;

    Ok(result)
}

pub(crate) fn load_quarantine_entry_with_config(
    artifact_id: &str,
    config: &AppConfig,
) -> Result<QuarantineEntry> {
    let repository = SqliteQuarantineRepository::open(config)?;
    load_accessible_entry(&repository, artifact_id)
}

pub(crate) fn with_quarantine_entry_artifact_with_config<T, F>(
    artifact_id: &str,
    config: &AppConfig,
    work: F,
) -> Result<T>
where
    F: FnOnce(&Path) -> Result<T>,
{
    let repository = SqliteQuarantineRepository::open(config)?;
    let entry = load_accessible_entry(&repository, artifact_id)?;

    let temp_dir = Builder::new()
        .prefix("claw-quarantine-")
        .tempdir()
        .map_err(|source| crate::ClawError::Io {
            path: std::env::temp_dir(),
            source,
        })?;

    let artifact_path = temp_dir.path().join(materialized_file_name(&entry));
    quarantine::restore_artifact_copy(&entry, Some(&artifact_path))?;

    work(&artifact_path)
}

pub(crate) fn list_quarantine_audit_entries_with_config(
    artifact_id: Option<&str>,
    limit: Option<usize>,
    config: &AppConfig,
) -> Result<Vec<QuarantineAuditEntry>> {
    let repository = SqliteQuarantineRepository::open(config)?;
    repository.list_audit_entries(artifact_id, limit)
}
