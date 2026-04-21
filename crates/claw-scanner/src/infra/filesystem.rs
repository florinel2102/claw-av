// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::FileContext,
    error::{ClawError, Result},
};
use memmap2::Mmap;
use std::{
    ffi::OsStr,
    fs::{self, File},
    io,
    ops::Deref,
    path::{Path, PathBuf},
};
use walkdir::{IntoIter, WalkDir};

pub(crate) struct ScanCandidate {
    pub path: PathBuf,
    pub metadata: fs::Metadata,
}

#[derive(Debug)]
pub(crate) enum LoadedFileBytes {
    Mapped(Mmap),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for LoadedFileBytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            LoadedFileBytes::Mapped(m) => m,
            LoadedFileBytes::Owned(v) => v,
        }
    }
}

impl Deref for LoadedFileBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Mapped(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

pub(crate) fn build_file_context(path: &Path, metadata: &fs::Metadata) -> FileContext {
    build_file_context_with_size(path, metadata.len())
}

pub(crate) fn build_virtual_file_context(path: &Path, size: u64) -> FileContext {
    build_file_context_with_size(path, size)
}

fn build_file_context_with_size(path: &Path, size: u64) -> FileContext {
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_owned();
    let extension = path
        .extension()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase);

    FileContext {
        name,
        path: path.to_path_buf(),
        extension,
        size,
    }
}

pub(crate) fn read_file_bytes(path: &Path) -> Result<LoadedFileBytes> {
    let file = File::open(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    // Prefer a memory-mapped view for regular-file scan paths and fall back to a heap buffer
    // when the platform or file handle does not support mapping.
    match unsafe { Mmap::map(&file) } {
        Ok(bytes) => Ok(LoadedFileBytes::Mapped(bytes)),
        Err(_) => fs::read(path)
            .map(LoadedFileBytes::Owned)
            .map_err(|source| ClawError::Io {
                path: path.to_path_buf(),
                source,
            }),
    }
}

pub(crate) fn normalize_file_candidate(path: &Path) -> Result<ScanCandidate> {
    let metadata = fs::metadata(path).map_err(|source| map_metadata_error(path, source))?;
    if !metadata.is_file() {
        return Err(ClawError::NotAFile(path.to_path_buf()));
    }

    let normalized_path = fs::canonicalize(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok(ScanCandidate {
        path: normalized_path,
        metadata,
    })
}

pub(crate) fn normalize_file_path(path: &Path) -> Result<PathBuf> {
    normalize_file_candidate(path).map(|candidate| candidate.path)
}

pub(crate) fn normalize_directory_path(path: &Path) -> Result<PathBuf> {
    let metadata = fs::metadata(path).map_err(|source| map_metadata_error(path, source))?;
    if !metadata.is_dir() {
        return Err(ClawError::NotADirectory(path.to_path_buf()));
    }

    fs::canonicalize(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(crate) fn walk_target_entries(path: &Path, recursive: bool) -> Result<(PathBuf, IntoIter)> {
    let root_path = normalize_directory_path(path)?;
    let max_depth = if recursive { usize::MAX } else { 1 };

    Ok((
        root_path.clone(),
        WalkDir::new(root_path)
            .follow_links(false)
            .max_depth(max_depth)
            .into_iter(),
    ))
}

pub(crate) fn map_metadata_error(path: &Path, source: io::Error) -> ClawError {
    if source.kind() == io::ErrorKind::NotFound {
        ClawError::PathNotFound(path.to_path_buf())
    } else {
        ClawError::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}
