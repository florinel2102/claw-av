// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::{QuarantineEntry, QuarantineExportResult},
    error::{ClawError, Result},
};
use serde::Serialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::{
    artifact_store::decrypt_artifact_to_path,
    layout::{apply_file_permissions, ensure_directory, temporary_sibling_path},
};

const MANIFEST_NAME: &str = "manifest.json";

pub(crate) fn export_artifact(
    entry: &QuarantineEntry,
    output: Option<&Path>,
    quarantine_root: &Path,
) -> Result<QuarantineExportResult> {
    let export_directory = resolve_export_directory(entry, output, quarantine_root)?;
    ensure_directory(&export_directory)?;

    let artifact_path = export_directory.join(export_file_name(entry));
    ensure_file_is_absent(&artifact_path, "export artifact path already exists")?;

    let manifest_path = export_directory.join(MANIFEST_NAME);
    ensure_file_is_absent(&manifest_path, "export manifest path already exists")?;

    decrypt_artifact_to_path(entry, &artifact_path)?;
    apply_file_permissions(&artifact_path)?;

    write_json_atomic(&manifest_path, entry)?;

    Ok(QuarantineExportResult {
        artifact_id: entry.artifact_id.clone(),
        export_directory,
        artifact_path,
        manifest_path,
    })
}

fn resolve_export_directory(
    entry: &QuarantineEntry,
    output: Option<&Path>,
    quarantine_root: &Path,
) -> Result<PathBuf> {
    match output {
        Some(path) => Ok(path.join(&entry.artifact_id)),
        None => {
            let root = quarantine_root
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| quarantine_root.to_path_buf());
            Ok(root.join("exports").join(&entry.artifact_id))
        }
    }
}

fn export_file_name(entry: &QuarantineEntry) -> String {
    if !entry.original_name.trim().is_empty() {
        return entry.original_name.clone();
    }

    entry
        .quarantined_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("artifact.bin")
        .to_owned()
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_directory(parent)?;
    }

    let bytes = serde_json::to_vec_pretty(value).map_err(ClawError::Json)?; //json pretty
    let temp_path = temporary_sibling_path(path)?;

    let result = (|| {
        fs::write(&temp_path, bytes).map_err(|source| ClawError::Io {
            path: temp_path.clone(),
            source,
        })?;

        apply_file_permissions(&temp_path)?;

        fs::rename(&temp_path, path).map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        apply_file_permissions(path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = remove_file_if_present(&temp_path);
    }

    result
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
