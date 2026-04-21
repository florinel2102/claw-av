// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{ClawError, Result};
use std::{fs, io, path::Path};

pub fn validate_secure_directory(path: &Path) -> Result<()> {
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
    fn accepts_private_directory() {
        let temp_dir = tempdir().expect("tempdir");
        validate_secure_directory(temp_dir.path()).expect("secure directory");
    }

    #[test]
    fn rejects_regular_file() {
        let temp_dir = tempdir().expect("tempdir");
        let file_path = temp_dir.path().join("file");
        fs::write(&file_path, b"claw").expect("write file");

        let error = validate_secure_directory(&file_path).expect_err("file should fail");
        let message = error.to_string();
        assert!(
            message.contains("not a directory"),
            "unexpected error: {message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_writable_directory() {
        let temp_dir = tempdir().expect("tempdir");
        let path = temp_dir.path().join("runtime");
        fs::create_dir(&path).expect("create directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).expect("chmod");

        let error = validate_secure_directory(&path).expect_err("world-writable should fail");
        let message = error.to_string();
        assert!(
            message.contains("world-writable"),
            "unexpected error: {message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_directory() {
        let temp_dir = tempdir().expect("tempdir");
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        fs::create_dir(&target).expect("create target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let error = validate_secure_directory(&link).expect_err("symlink should fail");
        let message = error.to_string();
        assert!(message.contains("symlink"), "unexpected error: {message}");
    }
}
