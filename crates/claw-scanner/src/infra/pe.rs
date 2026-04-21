// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{Result, domain::PeMetadata};
use std::path::Path;

pub(crate) fn has_pe_headers(path: &Path) -> Result<bool> {
    claw_formats::pe::has_pe_headers(path).map_err(super::error_map::map_formats_error)
}

pub(crate) fn parse_pe_metadata_bytes(bytes: &[u8]) -> Option<PeMetadata> {
    claw_formats::pe::parse_pe_metadata_bytes(bytes)
}
