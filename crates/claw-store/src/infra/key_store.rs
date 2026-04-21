// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::error::{ClawError, Result};
use rand::{RngCore, rngs::OsRng};
use std::{
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MASTER_KEY_FILE_NAME: &str = "quarantine.key";
const MASTER_KEY_SIZE: usize = 32;

pub(crate) type MasterKey = Zeroizing<[u8; MASTER_KEY_SIZE]>;

/// Loads the quarantine master key or creates it on first use.
pub(crate) fn load_or_create_master_key(root: &Path) -> Result<MasterKey> {
    let key_path = key_path(root);
    if key_path.is_file() {
        return load_master_key(root);
    }

    ensure_directory(root)?;

    let mut key = [0u8; MASTER_KEY_SIZE];
    OsRng.fill_bytes(&mut key);
    write_key_atomic(&key_path, &key)?;

    Ok(Zeroizing::new(key))
}

/// Loads an existing quarantine master key for read/decrypt flows.
pub(crate) fn load_master_key(root: &Path) -> Result<MasterKey> {
    let key_path = key_path(root);
    if !key_path.is_file() {
        return Err(ClawError::QuarantineFormat {
            path: key_path,
            message: String::from("missing quarantine master key"),
        });
    }

    load_master_key_from_path(&key_path)
}

/// Resolves the quarantine root from a stored artifact path.
pub(crate) fn quarantine_root_from_artifact_path(path: &Path) -> Result<PathBuf> {
    let artifact_dir = path
        .parent()
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))?;
    let entries_dir = artifact_dir
        .parent()
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))?;
    entries_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))
}

fn key_path(root: &Path) -> PathBuf {
    root.join(MASTER_KEY_FILE_NAME)
}

fn load_master_key_from_path(path: &Path) -> Result<MasterKey> {
    let bytes = fs::read(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.len() != MASTER_KEY_SIZE {
        return Err(ClawError::QuarantineFormat {
            path: path.to_path_buf(),
            message: format!(
                "invalid master key size (expected {MASTER_KEY_SIZE} bytes, got {})",
                bytes.len()
            ),
        });
    }

    let mut key = [0u8; MASTER_KEY_SIZE];
    key.copy_from_slice(&bytes);
    Ok(Zeroizing::new(key))
}

fn write_key_atomic(path: &Path, key: &[u8; MASTER_KEY_SIZE]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_directory(parent)?;
    }

    let temp_path = temporary_sibling_path(path)?;
    let result = (|| {
        fs::write(&temp_path, key).map_err(|source| ClawError::Io {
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

fn ensure_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    apply_directory_permissions(path)
}

fn temporary_sibling_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))?;
    let timestamp_ms = chrono::Utc::now().timestamp_millis();
    let unique = uuid::Uuid::new_v4();
    Ok(parent.join(format!(".{file_name}.tmp-{timestamp_ms}-{unique}")))
}

#[cfg(unix)]
fn apply_directory_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn apply_directory_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn apply_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn apply_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ClawError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}
