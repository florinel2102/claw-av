// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{ClawError, Result};
use std::{fs, io, path::Path};

pub(crate) fn validate_secure_directory(path: &Path) -> Result<()> {
    let symlink_metadata = fs::symlink_metadata(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if symlink_metadata.file_type().is_symlink() {
        return Err(io_error(path, "directory must not be a symlink"));
    }

    let metadata = fs::metadata(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if !metadata.is_dir() {
        return Err(io_error(path, "path is not a directory"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let current_uid = unsafe { libc::geteuid() } as u32;
        if metadata.uid() != current_uid {
            return Err(io_error(path, "directory is not owned by the current user"));
        }

        if metadata.permissions().mode() & 0o002 != 0 {
            return Err(io_error(path, "directory is world-writable"));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(path, "directory must not be a reparse point"));
        }

        crate::infra::windows_acl::validate_secure_path(path)?;
    }

    Ok(())
}

pub(crate) fn validate_secure_file(path: &Path) -> Result<()> {
    let symlink_metadata = fs::symlink_metadata(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if symlink_metadata.file_type().is_symlink() {
        return Err(io_error(path, "file must not be a symlink"));
    }

    let metadata = fs::metadata(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if !metadata.is_file() {
        return Err(io_error(path, "path is not a file"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let current_uid = unsafe { libc::geteuid() } as u32;
        if metadata.uid() != current_uid {
            return Err(io_error(path, "file is not owned by the current user"));
        }

        if metadata.permissions().mode() & 0o002 != 0 {
            return Err(io_error(path, "file is world-writable"));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(path, "file must not be a reparse point"));
        }

        crate::infra::windows_acl::validate_secure_path(path)?;
    }

    if let Some(parent) = path.parent() {
        validate_secure_directory(parent)?;
    }

    Ok(())
}

fn io_error(path: &Path, message: impl Into<String>) -> ClawError {
    ClawError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(message.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn accepts_private_file() {
        let temp_dir = tempdir().expect("tempdir");
        let file_path = temp_dir.path().join("claw.toml");
        fs::write(&file_path, b"scan = {}\n").expect("write file");
        validate_secure_file(&file_path).expect("secure file");
    }

    #[test]
    fn rejects_regular_directory() {
        let temp_dir = tempdir().expect("tempdir");
        let error = validate_secure_file(temp_dir.path()).expect_err("directory should fail");
        let message = error.to_string();
        assert!(
            message.contains("not a file"),
            "unexpected error: {message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_writable_file() {
        let temp_dir = tempdir().expect("tempdir");
        let file_path = temp_dir.path().join("claw.toml");
        fs::write(&file_path, b"scan = {}\n").expect("write file");
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o666)).expect("chmod");

        let error = validate_secure_file(&file_path).expect_err("world-writable should fail");
        let message = error.to_string();
        assert!(
            message.contains("world-writable"),
            "unexpected error: {message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_file() {
        let temp_dir = tempdir().expect("tempdir");
        let target = temp_dir.path().join("target.toml");
        let link = temp_dir.path().join("link.toml");
        fs::write(&target, b"scan = {}\n").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let error = validate_secure_file(&link).expect_err("symlink should fail");
        let message = error.to_string();
        assert!(message.contains("symlink"), "unexpected error: {message}");
    }
}
