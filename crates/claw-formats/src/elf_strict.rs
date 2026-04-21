// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{ElfMetadata, ElfSegment, ElfSource};
use goblin::elf::{Elf, header, program_header};

pub(super) fn parse_elf_metadata_bytes(bytes: &[u8]) -> Option<ElfMetadata> {
    let elf = Elf::parse(bytes).ok()?;
    let segments = elf
        .program_headers
        .iter()
        .map(|segment| ElfSegment {
            segment_type: segment_type_label(segment.p_type),
            file_offset: segment.p_offset,
            file_size: segment.p_filesz,
            virtual_address: segment.p_vaddr,
            virtual_size: segment.p_memsz,
            flags: segment.p_flags,
        })
        .collect();

    Some(ElfMetadata {
        source: ElfSource::Strict,
        class: if elf.is_64 {
            String::from("ELF64")
        } else {
            String::from("ELF32")
        },
        endianness: if elf.little_endian {
            String::from("little-endian")
        } else {
            String::from("big-endian")
        },
        architecture: machine_label(elf.header.e_machine),
        file_type: file_type_label(elf.header.e_type),
        entry_point: elf.entry,
        interpreter: elf.interpreter.map(str::to_owned),
        has_section_headers: elf.header.e_shoff != 0 && elf.header.e_shnum != 0,
        section_count: elf.section_headers.len(),
        segments,
        needed_libraries: elf
            .libraries
            .iter()
            .map(|library| (*library).to_owned())
            .collect(),
    })
}

fn machine_label(machine: u16) -> String {
    match machine {
        header::EM_386 => String::from("x86"),
        header::EM_X86_64 => String::from("x86_64"),
        header::EM_ARM => String::from("arm"),
        header::EM_AARCH64 => String::from("arm64"),
        header::EM_MIPS => String::from("mips"),
        header::EM_RISCV => String::from("riscv"),
        _ => format!("unknown(0x{machine:04x})"),
    }
}

fn file_type_label(file_type: u16) -> String {
    match file_type {
        header::ET_NONE => String::from("none"),
        header::ET_REL => String::from("relocatable"),
        header::ET_EXEC => String::from("executable"),
        header::ET_DYN => String::from("shared_object"),
        header::ET_CORE => String::from("core"),
        _ => format!("unknown(0x{file_type:04x})"),
    }
}

fn segment_type_label(segment_type: u32) -> String {
    match segment_type {
        program_header::PT_NULL => String::from("NULL"),
        program_header::PT_LOAD => String::from("LOAD"),
        program_header::PT_DYNAMIC => String::from("DYNAMIC"),
        program_header::PT_INTERP => String::from("INTERP"),
        program_header::PT_NOTE => String::from("NOTE"),
        program_header::PT_PHDR => String::from("PHDR"),
        program_header::PT_TLS => String::from("TLS"),
        _ => format!("unknown(0x{segment_type:08x})"),
    }
}
