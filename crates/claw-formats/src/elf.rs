// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::ElfMetadata;
use crate::{ClawError, Result};
use std::{fs::File, io::Read, path::Path};

#[path = "elf_strict.rs"]
mod elf_strict;
#[path = "elf_tolerant.rs"]
mod elf_tolerant;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

pub fn has_elf_headers(path: &Path) -> Result<bool> {
    let mut file = File::open(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut magic = [0u8; 4];

    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *ELF_MAGIC),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(source) => Err(ClawError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn parse_elf_metadata_bytes(bytes: &[u8]) -> Option<ElfMetadata> {
    if !bytes.starts_with(ELF_MAGIC) {
        return None;
    }

    elf_strict::parse_elf_metadata_bytes(bytes)
        .or_else(|| elf_tolerant::parse_elf_metadata_bytes(bytes))
}
