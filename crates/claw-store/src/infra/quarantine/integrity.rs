// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::{QuarantineEntry, QuarantineEntryStatus},
    error::{ClawError, Result},
    infra::{key_store, quarantine_crypto},
};

pub(crate) fn verify_entry_integrity(entry: &QuarantineEntry) -> Result<()> {
    if entry.status == QuarantineEntryStatus::Deleted {
        if entry.deleted_at.is_none() {
            return Err(ClawError::QuarantineIntegrity {
                artifact_id: entry.artifact_id.clone(),
                message: String::from("deleted quarantine entry is missing deleted_at"),
            });
        }

        return Ok(());
    }

    if !entry.quarantined_path.is_file() {
        return Err(ClawError::QuarantineIntegrity {
            artifact_id: entry.artifact_id.clone(),
            message: String::from("stored artifact is missing"),
        });
    }

    let root = key_store::quarantine_root_from_artifact_path(&entry.quarantined_path)?;
    let key = key_store::load_master_key(&root)?;
    let header = quarantine_crypto::read_container_header(&entry.quarantined_path)
        .map_err(|error| map_container_integrity_error(entry, error))?;

    if header.artifact_id != entry.artifact_id {
        return Err(ClawError::QuarantineIntegrity {
            artifact_id: entry.artifact_id.clone(),
            message: format!(
                "stored container artifact id mismatch (expected {}, got {})",
                entry.artifact_id, header.artifact_id
            ),
        });
    }

    if !header.original_sha256.eq_ignore_ascii_case(&entry.sha256) {
        return Err(ClawError::QuarantineIntegrity {
            artifact_id: entry.artifact_id.clone(),
            message: format!(
                "stored container SHA-256 mismatch (expected {}, got {})",
                entry.sha256, header.original_sha256
            ),
        });
    }

    quarantine_crypto::verify_container(
        &entry.quarantined_path,
        &entry.artifact_id,
        &entry.sha256,
        &key,
    )
    .map_err(|error| map_container_integrity_error(entry, error))?;

    Ok(())
}

fn map_container_integrity_error(entry: &QuarantineEntry, error: ClawError) -> ClawError {
    match error {
        ClawError::QuarantineFormat { message, .. } => ClawError::QuarantineIntegrity {
            artifact_id: entry.artifact_id.clone(),
            message,
        },
        other => other,
    }
}
