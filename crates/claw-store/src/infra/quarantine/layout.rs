// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::config::AppConfig,
    error::{ClawError, Result},
    validate_secure_directory,
};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

pub(super) const ENTRIES_DIR_NAME: &str = "entries";

pub(crate) fn quarantine_root(config: &AppConfig) -> Result<PathBuf> {
    if let Some(path) = env::var_os("CLAW_QUARANTINE_DIR") {
        return Ok(PathBuf::from(path));
    }

    let current_dir = env::current_dir().map_err(|source| ClawError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    Ok(current_dir.join(&config.quarantine.path))
}

pub(crate) fn ensure_layout(root: &Path) -> Result<()> {
    ensure_directory(root)?;
    ensure_directory(&entries_root(root))?;
    Ok(())
}

pub(super) fn entries_root(root: &Path) -> PathBuf {
    root.join(ENTRIES_DIR_NAME)
}

pub(super) fn ensure_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    apply_directory_permissions(path)?;
    validate_secure_directory(path)?;
    Ok(())
}

pub(super) fn temporary_sibling_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| ClawError::PathNotFound(path.to_path_buf()))?;
    let nonce = chrono::Utc::now().timestamp_millis();
    let unique = uuid::Uuid::new_v4();

    Ok(parent.join(format!(".{file_name}.tmp-{nonce}-{unique}")))
}

#[cfg(unix)]
pub(super) fn apply_directory_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
pub(super) fn apply_directory_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(super) fn apply_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
pub(super) fn apply_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}
