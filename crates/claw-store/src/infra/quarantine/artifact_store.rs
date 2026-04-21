// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::QuarantineEntry,
    error::{ClawError, Result},
    infra::{key_store, quarantine_crypto},
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::layout::{
    apply_file_permissions, ensure_directory, entries_root, temporary_sibling_path,
};

pub(crate) struct PreparedArtifactDeletion {
    original_path: PathBuf,
    staged_path: Option<PathBuf>,
}

pub(crate) fn allocate_artifact_id(root: &Path, sha256: &str) -> Result<String> {
    let prefix = sha256.get(..12).unwrap_or(sha256);
    let timestamp_ms = chrono::Utc::now().timestamp_millis();
    let id = uuid::Uuid::new_v4();
    let candidate = format!("{timestamp_ms}-{prefix}-{id}");

    if entries_root(root).join(&candidate).exists() {
        return Err(ClawError::QuarantineFormat {
            path: entries_root(root),
            message: String::from("could not allocate a unique quarantine artifact identifier"),
        });
    }

    Ok(candidate)
}

pub(crate) fn store_artifact_copy(
    root: &Path,
    artifact_id: &str,
    source_path: &Path,
    sha256: &str,
    _extension: Option<&str>,
) -> Result<PathBuf> {
    let artifact_dir = entries_root(root).join(artifact_id);
    ensure_directory(&artifact_dir)?;

    let quarantined_path = artifact_dir.join(quarantined_file_name(sha256));
    ensure_file_is_absent(&quarantined_path, "quarantine artifact path already exists")?;

    let key = key_store::load_or_create_master_key(root)?;
    write_encrypted_container_atomic(source_path, &quarantined_path, artifact_id, sha256, &key)?;

    Ok(quarantined_path)
}

pub(crate) fn restore_artifact_copy(
    entry: &QuarantineEntry,
    output: Option<&Path>,
) -> Result<PathBuf> {
    let target_path = resolve_restore_target(entry, output)?;

    if target_path.exists() {
        return Err(ClawError::Io {
            path: target_path,
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "restore target already exists",
            ),
        });
    }

    decrypt_artifact_to_path(entry, &target_path)?;
    apply_file_permissions(&target_path)?;
    Ok(target_path)
}

pub(crate) fn remove_artifact_copy(entry: &QuarantineEntry) -> Result<()> {
    if entry.quarantined_path.exists() {
        fs::remove_file(&entry.quarantined_path).map_err(|source| ClawError::Io {
            path: entry.quarantined_path.clone(),
            source,
        })?;
        remove_empty_artifact_directory(&entry.quarantined_path)?;
    }

    Ok(())
}

pub(crate) fn prepare_artifact_deletion(
    entry: &QuarantineEntry,
) -> Result<PreparedArtifactDeletion> {
    if !entry.quarantined_path.exists() {
        return Ok(PreparedArtifactDeletion {
            original_path: entry.quarantined_path.clone(),
            staged_path: None,
        });
    }

    let staged_path = temporary_sibling_path(&entry.quarantined_path)?;
    fs::rename(&entry.quarantined_path, &staged_path).map_err(|source| ClawError::Io {
        path: entry.quarantined_path.clone(),
        source,
    })?;

    Ok(PreparedArtifactDeletion {
        original_path: entry.quarantined_path.clone(),
        staged_path: Some(staged_path),
    })
}

impl PreparedArtifactDeletion {
    pub(crate) fn commit(self) -> Result<()> {
        let Some(staged_path) = self.staged_path else {
            return Ok(());
        };

        fs::remove_file(&staged_path).map_err(|source| ClawError::Io {
            path: staged_path.clone(),
            source,
        })?;
        remove_empty_artifact_directory(&staged_path)?;
        Ok(())
    }

    pub(crate) fn rollback(self) -> Result<()> {
        let Some(staged_path) = self.staged_path else {
            return Ok(());
        };

        fs::rename(&staged_path, &self.original_path).map_err(|source| ClawError::Io {
            path: self.original_path.clone(),
            source,
        })?;
        Ok(())
    }
}

pub(super) fn decrypt_artifact_to_path(entry: &QuarantineEntry, destination: &Path) -> Result<()> {
    if let Some(parent) = destination.parent() {
        ensure_directory(parent)?;
    }

    ensure_file_is_absent(destination, "destination path already exists")?;
    let root = key_store::quarantine_root_from_artifact_path(&entry.quarantined_path)?;
    let key = key_store::load_master_key(&root)?;
    let temp_path = temporary_sibling_path(destination)?;

    let result = (|| {
        quarantine_crypto::decrypt_container_to_path(
            &entry.quarantined_path,
            &temp_path,
            &entry.artifact_id,
            &entry.sha256,
            &key,
        )?;

        apply_file_permissions(&temp_path)?;
        fs::rename(&temp_path, destination).map_err(|source| ClawError::Io {
            path: destination.to_path_buf(),
            source,
        })?;
        Ok(())
    })();

    if result.is_err() {
        let _ = remove_file_if_present(&temp_path);
    }

    result
}

fn quarantined_file_name(sha256: &str) -> String {
    format!("{sha256}.{}", quarantine_crypto::container_extension())
}

fn resolve_restore_target(entry: &QuarantineEntry, output: Option<&Path>) -> Result<PathBuf> {
    match output {
        Some(path) if path.is_dir() => {
            let file_name = entry
                .original_path
                .file_name()
                .ok_or_else(|| ClawError::PathNotFound(entry.original_path.clone()))?;

            Ok(path.join(file_name))
        }
        Some(path) => Ok(path.to_path_buf()),
        None => Ok(entry.original_path.clone()),
    }
}

fn write_encrypted_container_atomic(
    source: &Path,
    destination: &Path,
    artifact_id: &str,
    sha256: &str,
    key: &key_store::MasterKey,
) -> Result<()> {
    if let Some(parent) = destination.parent() {
        ensure_directory(parent)?;
    }

    let temp_path = temporary_sibling_path(destination)?;
    let result = (|| {
        quarantine_crypto::encrypt_file_to_container(source, &temp_path, artifact_id, sha256, key)?;
        apply_file_permissions(&temp_path)?;
        fs::rename(&temp_path, destination).map_err(|source| ClawError::Io {
            path: destination.to_path_buf(),
            source,
        })?;
        apply_file_permissions(destination)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = remove_file_if_present(&temp_path);
    }

    result
}

fn remove_empty_artifact_directory(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };

    match fs::remove_dir(parent) {
        Ok(()) => Ok(()),
        Err(source)
            if matches!(
                source.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
            ) =>
        {
            Ok(())
        }
        Err(source) => Err(ClawError::Io {
            path: parent.to_path_buf(),
            source,
        }),
    }
}

fn ensure_file_is_absent(path: &Path, message: &str) -> Result<()> {
    if path.exists() {
        return Err(ClawError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::AlreadyExists, message),
        });
    }

    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ClawError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}
