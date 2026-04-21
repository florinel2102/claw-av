// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError,
    domain::{QuarantineEntry, QuarantineEntryStatus},
    error::Result,
    infra::quarantine,
    sqlite::repos::quarantine_repo::SqliteQuarantineRepository,
};

pub(super) fn load_entry(
    repository: &SqliteQuarantineRepository,
    artifact_id: &str,
) -> Result<QuarantineEntry> {
    repository
        .load_entry(artifact_id)?
        .ok_or_else(|| ClawError::QuarantineEntryNotFound(artifact_id.to_owned()))
}

pub(super) fn load_accessible_entry(
    repository: &SqliteQuarantineRepository,
    artifact_id: &str,
) -> Result<QuarantineEntry> {
    let entry = load_entry(repository, artifact_id)?;
    ensure_entry_is_accessible(&entry, artifact_id)?;
    Ok(entry)
}

pub(super) fn ensure_entry_is_accessible(entry: &QuarantineEntry, artifact_id: &str) -> Result<()> {
    if entry.status == QuarantineEntryStatus::Deleted {
        return Err(ClawError::QuarantineEntryDeleted(artifact_id.to_owned()));
    }

    quarantine::verify_entry_integrity(entry)
}

pub(super) fn materialized_file_name(entry: &QuarantineEntry) -> String {
    if !entry.original_name.trim().is_empty() {
        return entry.original_name.clone();
    }

    match entry.original_extension.as_deref() {
        Some(extension) if !extension.is_empty() => format!("artifact.{extension}"),
        _ => String::from("artifact.bin"),
    }
}
