// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{Result, domain::ElfMetadata};
use std::path::Path;

pub(crate) fn has_elf_headers(path: &Path) -> Result<bool> {
    claw_formats::elf::has_elf_headers(path).map_err(super::error_map::map_formats_error)
}

pub(crate) fn parse_elf_metadata_bytes(bytes: &[u8]) -> Option<ElfMetadata> {
    claw_formats::elf::parse_elf_metadata_bytes(bytes)
}
