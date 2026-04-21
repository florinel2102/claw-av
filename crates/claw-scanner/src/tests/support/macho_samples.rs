// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use goblin::mach::constants::cputype::{
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64, CPU_TYPE_X86_64,
};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_OBJECT: u32 = 0x1;
const MH_EXECUTE: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_SEGMENT_64: u32 = 0x19;
const LC_MAIN: u32 = 0x8000_0028;
const VM_PROT_READ: u32 = 0x1;
const VM_PROT_EXECUTE: u32 = 0x4;
const FAT_MAGIC: u32 = 0xcafe_babe;

const MACHO_HEADER_SIZE_64: usize = 32;
const SEGMENT_COMMAND_64_SIZE: usize = 72;
const DYLIB_COMMAND_SIZE: usize = 24;
const MAIN_COMMAND_SIZE: usize = 24;
const FAT_HEADER_SIZE: usize = 8;
const FAT_ARCH_SIZE: usize = 20;

struct MachoSegmentSpec<'a> {
    name: &'a str,
    virtual_address: u64,
    virtual_size: u64,
    file_offset: u64,
    file_size: u64,
    initial_protection: u32,
    max_protection: u32,
}

pub(crate) fn minimal_macho_x86_64_sample() -> Vec<u8> {
    build_thin_macho_64_sample_with_dylibs(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        &[MachoSegmentSpec {
            name: "__TEXT",
            virtual_address: 0x1_0000_0000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x100,
            initial_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
        }],
        &[],
        0x100,
    )
}

pub(crate) fn minimal_macho_arm64_sample() -> Vec<u8> {
    build_thin_macho_64_sample_with_dylibs(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        &[MachoSegmentSpec {
            name: "__TEXT",
            virtual_address: 0x1_0000_0000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x100,
            initial_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
        }],
        &[],
        0x100,
    )
}

pub(crate) fn fat_macho_sample() -> Vec<u8> {
    let x86_64 = minimal_macho_x86_64_sample();
    let arm64 = minimal_macho_arm64_sample();
    let first_offset = 0x100usize;
    let second_offset = first_offset + x86_64.len();
    let mut bytes = vec![0_u8; second_offset + arm64.len()];

    write_u32_be(&mut bytes, 0, FAT_MAGIC);
    write_u32_be(&mut bytes, 4, 2);

    write_fat_arch(
        &mut bytes,
        FAT_HEADER_SIZE,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        first_offset as u32,
        x86_64.len() as u32,
    );
    write_fat_arch(
        &mut bytes,
        FAT_HEADER_SIZE + FAT_ARCH_SIZE,
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        second_offset as u32,
        arm64.len() as u32,
    );

    bytes[first_offset..first_offset + x86_64.len()].copy_from_slice(&x86_64);
    bytes[second_offset..second_offset + arm64.len()].copy_from_slice(&arm64);

    bytes
}

pub(crate) fn truncated_macho_x86_64_sample() -> Vec<u8> {
    let mut bytes = minimal_macho_x86_64_sample();
    bytes.truncate(40);
    bytes
}

pub(crate) fn macho_sample_with_rwx_segment() -> Vec<u8> {
    build_thin_macho_64_sample_with_dylibs(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        &[
            MachoSegmentSpec {
                name: "__TEXT",
                virtual_address: 0x1_0000_0000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x180,
                initial_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            },
            MachoSegmentSpec {
                name: "__PAYLOAD",
                virtual_address: 0x1_0000_1000,
                virtual_size: 0x1000,
                file_offset: 0x80,
                file_size: 0x80,
                initial_protection: VM_PROT_READ | 0x2 | VM_PROT_EXECUTE,
                max_protection: VM_PROT_READ | 0x2 | VM_PROT_EXECUTE,
            },
        ],
        &[],
        0x100,
    )
}

pub(crate) fn macho_sample_with_non_executable_entry_segment() -> Vec<u8> {
    build_thin_macho_64_sample_with_dylibs(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        &[MachoSegmentSpec {
            name: "__TEXT",
            virtual_address: 0x1_0000_0000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x100,
            initial_protection: VM_PROT_READ | 0x2,
            max_protection: VM_PROT_READ | 0x2,
        }],
        &[],
        0x100,
    )
}

pub(crate) fn macho_sample_with_suspicious_dylib() -> Vec<u8> {
    build_thin_macho_64_sample_with_dylibs(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        &[MachoSegmentSpec {
            name: "__TEXT",
            virtual_address: 0x1_0000_0000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x100,
            initial_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
        }],
        &[
            "/usr/lib/libSystem.B.dylib",
            "/tmp/libinjector.dylib",
            "@rpath/libsubstrate.dylib",
        ],
        0x100,
    )
}

pub(crate) fn macho_sample_with_packer_like_layout() -> Vec<u8> {
    build_thin_macho_64_sample_with_dylibs(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        &[
            MachoSegmentSpec {
                name: "__TEXT",
                virtual_address: 0x1_0000_0000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x100,
                initial_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            },
            MachoSegmentSpec {
                name: "__PAYLOAD",
                virtual_address: 0x1_0000_1000,
                virtual_size: 0x1000,
                file_offset: 0x100,
                file_size: 0x80,
                initial_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            },
        ],
        &[],
        0x100,
    )
}

pub(crate) fn macho_object_sample_with_rwx_segment() -> Vec<u8> {
    build_thin_macho_64_object_sample(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        &[MachoSegmentSpec {
            name: "",
            virtual_address: 0x0,
            virtual_size: 0x10e7,
            file_offset: 0x550,
            file_size: 0x10e7,
            initial_protection: VM_PROT_READ | VM_PROT_EXECUTE | 0x2,
            max_protection: VM_PROT_READ | VM_PROT_EXECUTE | 0x2,
        }],
        None,
    )
}

pub(crate) fn macho_object_sample_with_inconsistent_layout() -> Vec<u8> {
    build_thin_macho_64_object_sample(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        &[
            MachoSegmentSpec {
                name: "__TEXT",
                virtual_address: 0x0,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x100,
                initial_protection: VM_PROT_READ | VM_PROT_EXECUTE | 0x2,
                max_protection: VM_PROT_READ | VM_PROT_EXECUTE | 0x2,
            },
            MachoSegmentSpec {
                name: "__PAGEZERO",
                virtual_address: 0x1000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0,
                initial_protection: 0,
                max_protection: 0,
            },
        ],
        Some(0x100),
    )
}

fn build_thin_macho_64_sample_with_dylibs(
    cputype: u32,
    cpusubtype: u32,
    segments: &[MachoSegmentSpec<'_>],
    dylibs: &[&str],
    entry_offset: u64,
) -> Vec<u8> {
    let dylib_commands_size: usize = dylibs
        .iter()
        .map(|library| dylib_command_size(library))
        .sum();
    let sizeofcmds =
        (segments.len() * SEGMENT_COMMAND_64_SIZE) + dylib_commands_size + MAIN_COMMAND_SIZE;
    let total_size = segments
        .iter()
        .map(|segment| segment.file_offset as usize + segment.file_size as usize)
        .max()
        .unwrap_or(0x100)
        .max(MACHO_HEADER_SIZE_64 + sizeofcmds)
        .max(0x100usize);
    let mut bytes = vec![0_u8; total_size];

    write_u32_le(&mut bytes, 0, MH_MAGIC_64);
    write_u32_le(&mut bytes, 4, cputype);
    write_u32_le(&mut bytes, 8, cpusubtype);
    write_u32_le(&mut bytes, 12, MH_EXECUTE);
    write_u32_le(&mut bytes, 16, (segments.len() + dylibs.len() + 1) as u32);
    write_u32_le(&mut bytes, 20, sizeofcmds as u32);
    write_u32_le(&mut bytes, 24, 0);
    write_u32_le(&mut bytes, 28, 0);

    for (index, segment) in segments.iter().enumerate() {
        let segment_offset = MACHO_HEADER_SIZE_64 + (index * SEGMENT_COMMAND_64_SIZE);
        write_u32_le(&mut bytes, segment_offset, LC_SEGMENT_64);
        write_u32_le(
            &mut bytes,
            segment_offset + 4,
            SEGMENT_COMMAND_64_SIZE as u32,
        );
        write_name(&mut bytes, segment_offset + 8, segment.name);
        write_u64_le(&mut bytes, segment_offset + 24, segment.virtual_address);
        write_u64_le(&mut bytes, segment_offset + 32, segment.virtual_size);
        write_u64_le(&mut bytes, segment_offset + 40, segment.file_offset);
        write_u64_le(&mut bytes, segment_offset + 48, segment.file_size);
        write_u32_le(&mut bytes, segment_offset + 56, segment.max_protection);
        write_u32_le(&mut bytes, segment_offset + 60, segment.initial_protection);
        write_u32_le(&mut bytes, segment_offset + 64, 0);
        write_u32_le(&mut bytes, segment_offset + 68, 0);
    }

    let mut command_offset = MACHO_HEADER_SIZE_64 + (segments.len() * SEGMENT_COMMAND_64_SIZE);
    for dylib in dylibs {
        let cmdsize = dylib_command_size(dylib);
        write_u32_le(&mut bytes, command_offset, LC_LOAD_DYLIB);
        write_u32_le(&mut bytes, command_offset + 4, cmdsize as u32);
        write_u32_le(&mut bytes, command_offset + 8, DYLIB_COMMAND_SIZE as u32);
        write_u32_le(&mut bytes, command_offset + 12, 0);
        write_u32_le(&mut bytes, command_offset + 16, 0);
        write_u32_le(&mut bytes, command_offset + 20, 0);

        let string_offset = command_offset + DYLIB_COMMAND_SIZE;
        bytes[string_offset..string_offset + dylib.len()].copy_from_slice(dylib.as_bytes());
        command_offset += cmdsize;
    }

    let main_offset = command_offset;
    write_u32_le(&mut bytes, main_offset, LC_MAIN);
    write_u32_le(&mut bytes, main_offset + 4, MAIN_COMMAND_SIZE as u32);
    write_u64_le(&mut bytes, main_offset + 8, entry_offset);
    write_u64_le(&mut bytes, main_offset + 16, 0);

    bytes
}

fn build_thin_macho_64_object_sample(
    cputype: u32,
    cpusubtype: u32,
    segments: &[MachoSegmentSpec<'_>],
    entry_offset: Option<u64>,
) -> Vec<u8> {
    let main_command_size = if entry_offset.is_some() {
        MAIN_COMMAND_SIZE
    } else {
        0
    };
    let sizeofcmds = (segments.len() * SEGMENT_COMMAND_64_SIZE) + main_command_size;
    let total_size = segments
        .iter()
        .map(|segment| segment.file_offset as usize + segment.file_size as usize)
        .max()
        .unwrap_or(0x100)
        .max(MACHO_HEADER_SIZE_64 + sizeofcmds)
        .max(0x100usize);
    let mut bytes = vec![0_u8; total_size];

    write_u32_le(&mut bytes, 0, MH_MAGIC_64);
    write_u32_le(&mut bytes, 4, cputype);
    write_u32_le(&mut bytes, 8, cpusubtype);
    write_u32_le(&mut bytes, 12, MH_OBJECT);
    write_u32_le(
        &mut bytes,
        16,
        (segments.len() + if entry_offset.is_some() { 1 } else { 0 }) as u32,
    );
    write_u32_le(&mut bytes, 20, sizeofcmds as u32);
    write_u32_le(&mut bytes, 24, 0);
    write_u32_le(&mut bytes, 28, 0);

    for (index, segment) in segments.iter().enumerate() {
        let segment_offset = MACHO_HEADER_SIZE_64 + (index * SEGMENT_COMMAND_64_SIZE);
        write_u32_le(&mut bytes, segment_offset, LC_SEGMENT_64);
        write_u32_le(
            &mut bytes,
            segment_offset + 4,
            SEGMENT_COMMAND_64_SIZE as u32,
        );
        write_name(&mut bytes, segment_offset + 8, segment.name);
        write_u64_le(&mut bytes, segment_offset + 24, segment.virtual_address);
        write_u64_le(&mut bytes, segment_offset + 32, segment.virtual_size);
        write_u64_le(&mut bytes, segment_offset + 40, segment.file_offset);
        write_u64_le(&mut bytes, segment_offset + 48, segment.file_size);
        write_u32_le(&mut bytes, segment_offset + 56, segment.max_protection);
        write_u32_le(&mut bytes, segment_offset + 60, segment.initial_protection);
        write_u32_le(&mut bytes, segment_offset + 64, 0);
        write_u32_le(&mut bytes, segment_offset + 68, 0);
    }

    if let Some(entry_offset) = entry_offset {
        let main_offset = MACHO_HEADER_SIZE_64 + (segments.len() * SEGMENT_COMMAND_64_SIZE);
        write_u32_le(&mut bytes, main_offset, LC_MAIN);
        write_u32_le(&mut bytes, main_offset + 4, MAIN_COMMAND_SIZE as u32);
        write_u64_le(&mut bytes, main_offset + 8, entry_offset);
        write_u64_le(&mut bytes, main_offset + 16, 0);
    }

    bytes
}

fn write_fat_arch(
    bytes: &mut [u8],
    offset: usize,
    cputype: u32,
    cpusubtype: u32,
    slice_offset: u32,
    size: u32,
) {
    write_u32_be(bytes, offset, cputype);
    write_u32_be(bytes, offset + 4, cpusubtype);
    write_u32_be(bytes, offset + 8, slice_offset);
    write_u32_be(bytes, offset + 12, size);
    write_u32_be(bytes, offset + 16, 0);
}

fn write_name(bytes: &mut [u8], offset: usize, name: &str) {
    let name_bytes = name.as_bytes();
    bytes[offset..offset + name_bytes.len()].copy_from_slice(name_bytes);
}

fn dylib_command_size(path: &str) -> usize {
    let size = DYLIB_COMMAND_SIZE + path.len() + 1;
    (size + 7) & !7
}

fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64_le(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_u32_be(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}
