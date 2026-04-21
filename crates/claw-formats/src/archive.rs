// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::error::{ClawError, Result};
use std::{
    fs::File,
    io::{BufReader, Cursor, Read, Seek},
    path::{Path, PathBuf},
};
use zip::{CompressionMethod, ZipArchive};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
}

impl ArchiveKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Zip => "ZIP archive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub name: String,
    pub uncompressed_size: u64,
    pub bytes: Option<Vec<u8>>,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ArchiveEntryView<'a> {
    pub name: &'a str,
    pub uncompressed_size: u64,
    pub bytes: Option<&'a [u8]>,
    pub skip_reason: Option<&'a str>,
}

pub fn detect_kind(path: &Path, bytes: &[u8]) -> Option<ArchiveKind> {
    if zip_magic(bytes) || detect_kind_from_path(path).is_some() {
        return Some(ArchiveKind::Zip);
    }

    None
}

pub fn detect_kind_from_path(path: &Path) -> Option<ArchiveKind> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);

    if matches!(extension.as_deref(), Some("zip")) {
        return Some(ArchiveKind::Zip);
    }

    None
}

pub fn parse_entries(kind: ArchiveKind, path: &Path, bytes: &[u8]) -> Result<Vec<ArchiveEntry>> {
    match kind {
        ArchiveKind::Zip => parse_zip_entries(path, bytes),
    }
}

pub fn entry_count_from_path(kind: ArchiveKind, path: &Path) -> Result<usize> {
    match kind {
        ArchiveKind::Zip => Ok(open_zip_archive_from_path(path)?.len()),
    }
}

pub fn visit_entries_from_path<F>(kind: ArchiveKind, path: &Path, mut visitor: F) -> Result<()>
where
    F: for<'a> FnMut(ArchiveEntryView<'a>),
{
    match kind {
        ArchiveKind::Zip => {
            let mut archive = open_zip_archive_from_path(path)?;
            visit_zip_entries(path, &mut archive, &mut visitor)
        }
    }
}

pub fn nested_path(outer_path: &Path, inner_name: &str) -> PathBuf {
    let normalized_inner = inner_name.trim_start_matches('/').replace('\\', "/");
    PathBuf::from(format!("{}::{}", outer_path.display(), normalized_inner))
}

pub fn is_nested_path(path: &Path) -> bool {
    path.to_string_lossy().contains("::")
}

fn parse_zip_entries(path: &Path, bytes: &[u8]) -> Result<Vec<ArchiveEntry>> {
    parse_zip_entries_from_reader(path, Cursor::new(bytes))
}

fn open_zip_archive_from_path(path: &Path) -> Result<ZipArchive<BufReader<File>>> {
    let file = File::open(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    ZipArchive::new(BufReader::new(file))
        .map_err(|error| archive_parse_error(path, format!("invalid ZIP archive: {error}")))
}

fn parse_zip_entries_from_reader<R>(path: &Path, reader: R) -> Result<Vec<ArchiveEntry>>
where
    R: Read + Seek,
{
    let mut archive = ZipArchive::new(reader)
        .map_err(|error| archive_parse_error(path, format!("invalid ZIP archive: {error}")))?;
    let mut entries = Vec::new();
    visit_zip_entries(path, &mut archive, &mut |entry| {
        entries.push(ArchiveEntry {
            name: entry.name.to_owned(),
            uncompressed_size: entry.uncompressed_size,
            bytes: entry.bytes.map(|bytes| bytes.to_vec()),
            skip_reason: entry.skip_reason.map(str::to_owned),
        });
    })?;
    Ok(entries)
}

fn visit_zip_entries<R, F>(path: &Path, archive: &mut ZipArchive<R>, visitor: &mut F) -> Result<()>
where
    R: Read + Seek,
    F: for<'a> FnMut(ArchiveEntryView<'a>),
{
    let mut entry_buffer = Vec::new();

    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(|error| {
            archive_parse_error(path, format!("failed to read ZIP entry {index}: {error}"))
        })?;
        let name = entry.name().replace('\\', "/");
        if entry.is_dir() || name.ends_with('/') {
            continue;
        }

        let uncompressed_size = entry.size();
        let (entry_bytes, skip_reason) = if entry.encrypted() {
            (
                None,
                Some(String::from(
                    "ZIP entry is password-protected and was skipped",
                )),
            )
        } else if !is_supported_zip_method(entry.compression()) {
            let compression_method = compression_method_code(entry.compression());
            let method_label = compression_method_label(entry.compression());
            (
                None,
                Some(format!(
                    "ZIP entry uses {method_label} compression (method {compression_method}) and was skipped"
                )),
            )
        } else {
            drop(entry);
            let mut entry = archive.by_index(index).map_err(|error| {
                archive_parse_error(path, format!("failed to read ZIP entry {index}: {error}"))
            })?;
            entry_buffer.clear();
            entry.read_to_end(&mut entry_buffer).map_err(|error| {
                archive_parse_error(path, format!("failed to extract ZIP entry {name}: {error}"))
            })?;
            (Some(entry_buffer.as_slice()), None)
        };

        visitor(ArchiveEntryView {
            name: &name,
            uncompressed_size,
            bytes: entry_bytes,
            skip_reason: skip_reason.as_deref(),
        });
    }

    Ok(())
}

fn is_supported_zip_method(method: CompressionMethod) -> bool {
    matches!(
        method,
        CompressionMethod::Stored | CompressionMethod::Deflated
    )
}

fn compression_method_label(method: CompressionMethod) -> &'static str {
    match method {
        CompressionMethod::Stored => "stored",
        CompressionMethod::Deflated => "deflate",
        _ => "unsupported",
    }
}

fn compression_method_code(method: CompressionMethod) -> u16 {
    #[allow(deprecated)]
    match method {
        CompressionMethod::Unsupported(value) => value,
        _ => method.to_u16(),
    }
}

fn zip_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

fn archive_parse_error(path: &Path, message: impl Into<String>) -> ClawError {
    ClawError::ArchiveParse {
        path: path.to_path_buf(),
        message: message.into(),
    }
}
