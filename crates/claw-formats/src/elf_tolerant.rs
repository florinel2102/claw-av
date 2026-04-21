// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{ElfMetadata, ElfSource};

const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

pub(super) fn parse_elf_metadata_bytes(bytes: &[u8]) -> Option<ElfMetadata> {
    if bytes.len() < 16 {
        return None;
    }

    let class = bytes[EI_CLASS];
    let little_endian = match bytes[EI_DATA] {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        _ => return None,
    };

    let (machine_offset, file_type_offset, entry_offset, shoff_offset, shnum_offset) = match class {
        ELFCLASS32 => (18, 16, 24, 32, 48),
        ELFCLASS64 => (18, 16, 24, 40, 60),
        _ => return None,
    };

    let file_type = read_u16(bytes, file_type_offset, little_endian)?;
    let machine = read_u16(bytes, machine_offset, little_endian)?;
    let entry_point = match class {
        ELFCLASS32 => u64::from(read_u32(bytes, entry_offset, little_endian)?),
        ELFCLASS64 => read_u64(bytes, entry_offset, little_endian)?,
        _ => return None,
    };
    let has_section_headers = match class {
        ELFCLASS32 => read_u32(bytes, shoff_offset, little_endian)? != 0,
        ELFCLASS64 => read_u64(bytes, shoff_offset, little_endian)? != 0,
        _ => false,
    };
    let section_count = usize::from(read_u16(bytes, shnum_offset, little_endian)?);

    Some(ElfMetadata {
        source: ElfSource::Tolerant,
        class: match class {
            ELFCLASS32 => String::from("ELF32"),
            ELFCLASS64 => String::from("ELF64"),
            _ => return None,
        },
        endianness: if little_endian {
            String::from("little-endian")
        } else {
            String::from("big-endian")
        },
        architecture: machine_label(machine),
        file_type: file_type_label(file_type),
        entry_point,
        interpreter: None,
        has_section_headers,
        section_count,
        segments: Vec::new(),
        needed_libraries: Vec::new(),
    })
}

fn machine_label(machine: u16) -> String {
    match machine {
        0x0003 => String::from("x86"),
        0x003e => String::from("x86_64"),
        0x0028 => String::from("arm"),
        0x00b7 => String::from("arm64"),
        0x0008 => String::from("mips"),
        0x00f3 => String::from("riscv"),
        _ => format!("unknown(0x{machine:04x})"),
    }
}

fn file_type_label(file_type: u16) -> String {
    match file_type {
        0x0000 => String::from("none"),
        0x0001 => String::from("relocatable"),
        0x0002 => String::from("executable"),
        0x0003 => String::from("shared_object"),
        0x0004 => String::from("core"),
        _ => format!("unknown(0x{file_type:04x})"),
    }
}

fn read_u16(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(if little_endian {
        u16::from_le_bytes([slice[0], slice[1]])
    } else {
        u16::from_be_bytes([slice[0], slice[1]])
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
