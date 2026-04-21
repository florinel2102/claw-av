use crate::domain::{PeMetadata, PeSource};
use crate::{ClawError, Result};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

#[path = "pe_strict.rs"]
mod pe_strict;
#[path = "pe_tolerant.rs"]
mod pe_tolerant;

const DOS_MAGIC: &[u8; 2] = b"MZ";
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const DOS_LFANEW_OFFSET: usize = 0x3c;

pub fn has_pe_headers(path: &Path) -> Result<bool> {
    let mut file = File::open(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut dos_header = [0u8; DOS_LFANEW_OFFSET + 4];

    match file.read_exact(&mut dos_header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(source) => {
            return Err(ClawError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    if &dos_header[..2] != DOS_MAGIC {
        return Ok(false);
    }

    let pe_offset = match read_u32_le(&dos_header, DOS_LFANEW_OFFSET) {
        Some(offset) => offset as u64,
        None => return Ok(false),
    };

    file.seek(SeekFrom::Start(pe_offset))
        .map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let mut signature = [0u8; 4];
    match file.read_exact(&mut signature) {
        Ok(()) => Ok(signature == *PE_SIGNATURE),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(source) => Err(ClawError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn parse_pe_metadata_bytes(bytes: &[u8]) -> Option<PeMetadata> {
    if let Some(mut metadata) = pe_strict::parse_pe_metadata_bytes(bytes) {
        pe_tolerant::enrich_metadata(bytes, &mut metadata);
        let (overlay_offset, overlay_size) = pe_tolerant::parse_overlay(bytes, &metadata.sections);
        metadata.overlay_offset = overlay_offset;
        metadata.overlay_size = overlay_size;
        metadata.source = PeSource::Mixed;
        return Some(metadata);
    }

    pe_tolerant::parse_pe_metadata_bytes(bytes)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
