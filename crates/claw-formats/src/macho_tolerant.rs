// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::{MachoMetadata, MachoSlice, MachoSource},
    macho::{MachoMagic, parse_macho_magic},
};
use goblin::mach::{
    constants::cputype::get_arch_name_from_types, header, header::Header, load_command,
};

const FAT_HEADER_SIZE: usize = 8;
const FAT_ARCH_SIZE: usize = 20;

pub(super) fn parse_macho_metadata_bytes(bytes: &[u8]) -> Option<MachoMetadata> {
    let magic = parse_macho_magic(bytes.get(..4)?.try_into().ok()?)?;

    match magic {
        MachoMagic::Thin {
            is_64,
            little_endian,
        } => parse_thin_slice(bytes, 0, bytes.len() as u64, is_64, little_endian).map(|slice| {
            MachoMetadata {
                source: MachoSource::Tolerant,
                is_universal: false,
                slices: vec![slice],
            }
        }),
        MachoMagic::Fat => {
            let nfat_arch = read_u32(bytes, 4, false)? as usize;
            let mut slices = Vec::new();

            for index in 0..nfat_arch {
                let arch_offset = FAT_HEADER_SIZE + (index * FAT_ARCH_SIZE);
                let cputype = read_u32(bytes, arch_offset, false)?;
                let cpusubtype = read_u32(bytes, arch_offset + 4, false)?;
                let offset = u64::from(read_u32(bytes, arch_offset + 8, false)?);
                let size = u64::from(read_u32(bytes, arch_offset + 12, false)?);
                let is_64 = (cputype & 0x0100_0000) == 0x0100_0000;
                let architecture = get_arch_name_from_types(cputype, cpusubtype)
                    .unwrap_or("unknown")
                    .to_owned();

                let mut slice = MachoSlice {
                    architecture,
                    endianness: String::from("unknown"),
                    file_type: String::from("unknown"),
                    is_64,
                    file_offset: offset,
                    file_size: size,
                    entry_point: 0,
                    has_main_entry_command: false,
                    old_style_entry: false,
                    has_code_signature: false,
                    dylibs: Vec::new(),
                    segments: Vec::new(),
                };

                if let Some(embedded_bytes) =
                    bytes.get(offset as usize..offset.saturating_add(size) as usize)
                    && let Some(magic_bytes) =
                        embedded_bytes.get(..4).and_then(|b| b.try_into().ok())
                    && let Some(MachoMagic::Thin {
                        is_64,
                        little_endian,
                    }) = parse_macho_magic(magic_bytes)
                    && let Some(parsed_slice) =
                        parse_thin_slice(embedded_bytes, offset, size, is_64, little_endian)
                {
                    slice = parsed_slice;
                }

                slices.push(slice);
            }

            if slices.is_empty() {
                return None;
            }

            Some(MachoMetadata {
                source: MachoSource::Tolerant,
                is_universal: true,
                slices,
            })
        }
    }
}

fn parse_thin_slice(
    bytes: &[u8],
    file_offset: u64,
    file_size: u64,
    is_64: bool,
    little_endian: bool,
) -> Option<MachoSlice> {
    let header = parse_header(bytes, is_64, little_endian)?;
    let architecture = get_arch_name_from_types(header.cputype(), header.cpusubtype())
        .unwrap_or("unknown")
        .to_owned();
    let mut entry_point = 0_u64;
    let mut has_main_entry_command = false;
    let mut old_style_entry = false;
    let mut has_code_signature = false;
    let header_size = if is_64 { 32 } else { 28 };
    let mut command_offset = header_size;

    for _ in 0..header.ncmds {
        let command = read_u32(bytes, command_offset, little_endian)?;
        let command_size = read_u32(bytes, command_offset + 4, little_endian)? as usize;
        if command_size < 8 {
            break;
        }

        match command {
            load_command::LC_MAIN => {
                let entry_off = read_u64(bytes, command_offset + 8, little_endian)?;
                entry_point = entry_off;
                has_main_entry_command = true;
            }
            load_command::LC_UNIXTHREAD => {
                old_style_entry = true;
            }
            load_command::LC_CODE_SIGNATURE => {
                has_code_signature = true;
            }
            _ => {}
        }

        command_offset = command_offset.saturating_add(command_size);
        if command_offset > bytes.len() {
            break;
        }
    }

    Some(MachoSlice {
        architecture,
        endianness: if little_endian {
            String::from("little-endian")
        } else {
            String::from("big-endian")
        },
        file_type: header::filetype_to_str(header.filetype).to_ascii_lowercase(),
        is_64,
        file_offset,
        file_size,
        entry_point,
        has_main_entry_command,
        old_style_entry,
        has_code_signature,
        dylibs: Vec::new(),
        segments: Vec::new(),
    })
}

fn parse_header(bytes: &[u8], is_64: bool, little_endian: bool) -> Option<Header> {
    let cputype = read_u32(bytes, 4, little_endian)?;
    let cpusubtype = read_u32(bytes, 8, little_endian)?;
    let filetype = read_u32(bytes, 12, little_endian)?;
    let ncmds = read_u32(bytes, 16, little_endian)? as usize;
    let sizeofcmds = read_u32(bytes, 20, little_endian)?;
    let flags = read_u32(bytes, 24, little_endian)?;
    let reserved = if is_64 {
        read_u32(bytes, 28, little_endian)?
    } else {
        0
    };

    Some(Header {
        magic: read_u32(bytes, 0, little_endian)?,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
        reserved,
    })
}

fn read_u32(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(if little_endian {
        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
    } else {
        u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
    })
}

fn read_u64(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(if little_endian {
        u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    } else {
        u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    })
}
