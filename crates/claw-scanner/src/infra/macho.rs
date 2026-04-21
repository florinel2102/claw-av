// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{Result, domain::MachoMetadata};
use std::path::Path;

pub(crate) fn has_macho_headers(path: &Path) -> Result<bool> {
    claw_formats::macho::has_macho_headers(path).map_err(super::error_map::map_formats_error)
}

pub(crate) fn parse_macho_metadata_bytes(bytes: &[u8]) -> Option<MachoMetadata> {
    claw_formats::macho::parse_macho_metadata_bytes(bytes)
}
