// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::MachoMetadata;
use crate::{ClawError, Result};
use std::{fs::File, io::Read, path::Path};

#[path = "macho_strict.rs"]
mod macho_strict;
#[path = "macho_tolerant.rs"]
mod macho_tolerant;

pub fn has_macho_headers(path: &Path) -> Result<bool> {
    let mut file = File::open(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut magic = [0u8; 4];

    match file.read_exact(&mut magic) {
        Ok(()) => Ok(parse_macho_magic(magic).is_some()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(source) => Err(ClawError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn parse_macho_metadata_bytes(bytes: &[u8]) -> Option<MachoMetadata> {
    let magic = bytes.get(..4)?.try_into().ok()?;
    parse_macho_magic(magic)?;

    macho_strict::parse_macho_metadata_bytes(bytes)
        .or_else(|| macho_tolerant::parse_macho_metadata_bytes(bytes))
}

pub(super) fn parse_macho_magic(bytes: [u8; 4]) -> Option<MachoMagic> {
    let big_endian = u32::from_be_bytes(bytes);
    let little_endian = u32::from_le_bytes(bytes);

    match (big_endian, little_endian) {
        (0xcafe_babe, _) | (0xbeba_feca, _) => Some(MachoMagic::Fat),
        (0xfeed_face, _) | (_, 0xfeed_face) => Some(MachoMagic::Thin {
            is_64: false,
            little_endian: little_endian == 0xfeed_face,
        }),
        (0xfeed_facf, _) | (_, 0xfeed_facf) => Some(MachoMagic::Thin {
            is_64: true,
            little_endian: little_endian == 0xfeed_facf,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MachoMagic {
    Thin { is_64: bool, little_endian: bool },
    Fat,
}
