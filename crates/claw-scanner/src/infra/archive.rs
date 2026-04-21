// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::Result;
pub(crate) use claw_formats::archive::{ArchiveEntry, ArchiveEntryView, ArchiveKind};
use std::path::{Path, PathBuf};

pub(crate) fn detect_kind(path: &Path, bytes: &[u8]) -> Option<ArchiveKind> {
    claw_formats::archive::detect_kind(path, bytes)
}

pub(crate) fn detect_kind_from_path(path: &Path) -> Option<ArchiveKind> {
    claw_formats::archive::detect_kind_from_path(path)
}

pub(crate) fn parse_entries(
    kind: ArchiveKind,
    path: &Path,
    bytes: &[u8],
) -> Result<Vec<ArchiveEntry>> {
    claw_formats::archive::parse_entries(kind, path, bytes)
        .map_err(super::error_map::map_formats_error)
}

pub(crate) fn entry_count_from_path(kind: ArchiveKind, path: &Path) -> Result<usize> {
    claw_formats::archive::entry_count_from_path(kind, path)
        .map_err(super::error_map::map_formats_error)
}

pub(crate) fn visit_entries_from_path<F>(kind: ArchiveKind, path: &Path, visitor: F) -> Result<()>
where
    F: for<'a> FnMut(ArchiveEntryView<'a>),
{
    claw_formats::archive::visit_entries_from_path(kind, path, visitor)
        .map_err(super::error_map::map_formats_error)
}

pub(crate) fn nested_path(outer_path: &Path, inner_name: &str) -> PathBuf {
    claw_formats::archive::nested_path(outer_path, inner_name)
}
