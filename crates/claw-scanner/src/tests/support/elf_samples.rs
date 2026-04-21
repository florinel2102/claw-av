// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELF_CLASS_32: u8 = 1;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const ELF_VERSION_CURRENT: u8 = 1;
const ELF_OS_ABI_SYSV: u8 = 0;
const ELF_TYPE_EXECUTABLE: u16 = 2;
const ELF_MACHINE_X86: u16 = 3;
const ELF_MACHINE_X86_64: u16 = 62;
const ELF_PROGRAM_HEADER_LOAD: u32 = 1;
const ELF_SEGMENT_FLAGS_RW: u32 = 0x6;
const ELF_SEGMENT_FLAGS_RX: u32 = 0x5;
const ELF_SEGMENT_FLAGS_RWX: u32 = 0x7;
const ELF64_HEADER_SIZE: usize = 64;
const ELF64_PROGRAM_HEADER_SIZE: usize = 56;
const ELF64_SECTION_HEADER_SIZE: usize = 64;
const ELF32_SECTION_HEADER_SIZE: usize = 40;

struct Elf64SegmentSpec {
    segment_type: u32,
    flags: u32,
    file_offset: usize,
    file_size: usize,
    virtual_address: u64,
}

struct Elf64SampleOptions<'a> {
    interpreter: Option<&'a str>,
    include_section_headers: bool,
    needed_libraries: &'a [&'a str],
}

pub(crate) fn minimal_elf64_sample() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[Elf64SegmentSpec {
            segment_type: ELF_PROGRAM_HEADER_LOAD,
            flags: ELF_SEGMENT_FLAGS_RX,
            file_offset: 0x100,
            file_size: 0x20,
            virtual_address: 0x401000,
        }],
        Elf64SampleOptions {
            interpreter: None,
            include_section_headers: true,
            needed_libraries: &[],
        },
    )
}

pub(crate) fn elf_sample_with_rwx_load_segment() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[
            Elf64SegmentSpec {
                segment_type: ELF_PROGRAM_HEADER_LOAD,
                flags: ELF_SEGMENT_FLAGS_RX,
                file_offset: 0x100,
                file_size: 0x20,
                virtual_address: 0x401000,
            },
            Elf64SegmentSpec {
                segment_type: ELF_PROGRAM_HEADER_LOAD,
                flags: ELF_SEGMENT_FLAGS_RWX,
                file_offset: 0x200,
                file_size: 0x20,
                virtual_address: 0x402000,
            },
        ],
        Elf64SampleOptions {
            interpreter: None,
            include_section_headers: true,
            needed_libraries: &[],
        },
    )
}

pub(crate) fn elf_sample_with_non_executable_entry_segment() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[Elf64SegmentSpec {
            segment_type: ELF_PROGRAM_HEADER_LOAD,
            flags: ELF_SEGMENT_FLAGS_RW,
            file_offset: 0x100,
            file_size: 0x20,
            virtual_address: 0x401000,
        }],
        Elf64SampleOptions {
            interpreter: None,
            include_section_headers: true,
            needed_libraries: &[],
        },
    )
}

pub(crate) fn elf_sample_with_unusual_interpreter() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[Elf64SegmentSpec {
            segment_type: ELF_PROGRAM_HEADER_LOAD,
            flags: ELF_SEGMENT_FLAGS_RX,
            file_offset: 0x100,
            file_size: 0x20,
            virtual_address: 0x401000,
        }],
        Elf64SampleOptions {
            interpreter: Some("/tmp/ld-linux-x86-64.so.2"),
            include_section_headers: true,
            needed_libraries: &[],
        },
    )
}

pub(crate) fn elf_sample_without_section_headers() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[Elf64SegmentSpec {
            segment_type: ELF_PROGRAM_HEADER_LOAD,
            flags: ELF_SEGMENT_FLAGS_RX,
            file_offset: 0x100,
            file_size: 0x20,
            virtual_address: 0x401000,
        }],
        Elf64SampleOptions {
            interpreter: None,
            include_section_headers: false,
            needed_libraries: &[],
        },
    )
}

pub(crate) fn elf_sample_with_suspicious_needed_library() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[Elf64SegmentSpec {
            segment_type: ELF_PROGRAM_HEADER_LOAD,
            flags: ELF_SEGMENT_FLAGS_RX,
            file_offset: 0x100,
            file_size: 0x180,
            virtual_address: 0x401000,
        }],
        Elf64SampleOptions {
            interpreter: None,
            include_section_headers: true,
            needed_libraries: &["libprocesshider.so"],
        },
    )
}

pub(crate) fn elf_sample_with_packer_like_layout() -> Vec<u8> {
    build_elf64_sample(
        0x401000_u64,
        &[
            Elf64SegmentSpec {
                segment_type: ELF_PROGRAM_HEADER_LOAD,
                flags: ELF_SEGMENT_FLAGS_RX,
                file_offset: 0x100,
                file_size: 0x80,
                virtual_address: 0x401000,
            },
            Elf64SegmentSpec {
                segment_type: ELF_PROGRAM_HEADER_LOAD,
                flags: ELF_SEGMENT_FLAGS_RX,
                file_offset: 0x200,
                file_size: 0x80,
                virtual_address: 0x402000,
            },
        ],
        Elf64SampleOptions {
            interpreter: None,
            include_section_headers: false,
            needed_libraries: &[],
        },
    )
}

fn build_elf64_sample(
    entry_point: u64,
    segments: &[Elf64SegmentSpec],
    options: Elf64SampleOptions<'_>,
) -> Vec<u8> {
    let program_header_offset = ELF64_HEADER_SIZE;
    let interpreter_bytes = options.interpreter.map(|interpreter| {
        let mut bytes = interpreter.as_bytes().to_vec();
        bytes.push(0);
        bytes
    });
    let needed_library_offsets = options
        .needed_libraries
        .iter()
        .scan(1usize, |offset, library| {
            let current = *offset;
            *offset = offset.saturating_add(library.len() + 1);
            Some(current)
        })
        .collect::<Vec<_>>();
    let dynstr_size = if options.needed_libraries.is_empty() {
        0
    } else {
        1 + options
            .needed_libraries
            .iter()
            .map(|library| library.len() + 1)
            .sum::<usize>()
    };
    let dynamic_entry_count = if options.needed_libraries.is_empty() {
        0
    } else {
        options.needed_libraries.len() + 3
    };
    let dynamic_size = dynamic_entry_count * 16;
    let mapped_data_end = segments
        .iter()
        .map(|segment| segment.file_offset + segment.file_size)
        .max()
        .unwrap_or(ELF64_HEADER_SIZE);
    let interpreter_offset = mapped_data_end;
    let interpreter_end = interpreter_offset
        + interpreter_bytes
            .as_ref()
            .map(|bytes| bytes.len())
            .unwrap_or(0);
    let dynamic_offset = if dynamic_size > 0 {
        mapped_data_end.saturating_sub(dynamic_size + dynstr_size)
    } else {
        interpreter_end
    };
    let dynstr_offset = dynamic_offset + dynamic_size;
    let section_header_offset = interpreter_end.max(dynstr_offset + dynstr_size);
    let max_file_end = segments
        .iter()
        .map(|segment| segment.file_offset + segment.file_size)
        .max()
        .unwrap_or(ELF64_HEADER_SIZE)
        .max(
            interpreter_bytes
                .as_ref()
                .map(|bytes| interpreter_offset + bytes.len())
                .unwrap_or(ELF64_HEADER_SIZE),
        )
        .max(if dynamic_size > 0 {
            dynamic_offset + dynamic_size
        } else {
            ELF64_HEADER_SIZE
        })
        .max(if dynstr_size > 0 {
            dynstr_offset + dynstr_size
        } else {
            ELF64_HEADER_SIZE
        })
        .max(if options.include_section_headers {
            section_header_offset + ELF64_SECTION_HEADER_SIZE
        } else {
            ELF64_HEADER_SIZE
        });
    let mut bytes = vec![0_u8; max_file_end];
    let program_header_count =
        segments.len() + usize::from(interpreter_bytes.is_some()) + usize::from(dynamic_size > 0);

    bytes[0..4].copy_from_slice(ELF_MAGIC);
    bytes[4] = ELF_CLASS_64;
    bytes[5] = ELF_DATA_LSB;
    bytes[6] = ELF_VERSION_CURRENT;
    bytes[7] = ELF_OS_ABI_SYSV;
    bytes[16..18].copy_from_slice(&ELF_TYPE_EXECUTABLE.to_le_bytes());
    bytes[18..20].copy_from_slice(&ELF_MACHINE_X86_64.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&entry_point.to_le_bytes());
    bytes[32..40].copy_from_slice(&(program_header_offset as u64).to_le_bytes());
    bytes[40..48].copy_from_slice(
        &(if options.include_section_headers {
            section_header_offset as u64
        } else {
            0
        })
        .to_le_bytes(),
    );
    bytes[48..52].copy_from_slice(&0_u32.to_le_bytes());
    bytes[52..54].copy_from_slice(&(ELF64_HEADER_SIZE as u16).to_le_bytes());
    bytes[54..56].copy_from_slice(&(ELF64_PROGRAM_HEADER_SIZE as u16).to_le_bytes());
    bytes[56..58].copy_from_slice(&(program_header_count as u16).to_le_bytes());
    bytes[58..60].copy_from_slice(
        &(if options.include_section_headers {
            ELF64_SECTION_HEADER_SIZE as u16
        } else {
            0
        })
        .to_le_bytes(),
    );
    bytes[60..62].copy_from_slice(
        &(if options.include_section_headers {
            1_u16
        } else {
            0_u16
        })
        .to_le_bytes(),
    );
    bytes[62..64].copy_from_slice(&0_u16.to_le_bytes());

    for (index, segment) in segments.iter().enumerate() {
        let program_header_base = program_header_offset + (index * ELF64_PROGRAM_HEADER_SIZE);

        bytes[program_header_base..program_header_base + 4]
            .copy_from_slice(&segment.segment_type.to_le_bytes());
        bytes[program_header_base + 4..program_header_base + 8]
            .copy_from_slice(&segment.flags.to_le_bytes());
        bytes[program_header_base + 8..program_header_base + 16]
            .copy_from_slice(&(segment.file_offset as u64).to_le_bytes());
        bytes[program_header_base + 16..program_header_base + 24]
            .copy_from_slice(&segment.virtual_address.to_le_bytes());
        bytes[program_header_base + 24..program_header_base + 32]
            .copy_from_slice(&segment.virtual_address.to_le_bytes());
        bytes[program_header_base + 32..program_header_base + 40]
            .copy_from_slice(&(segment.file_size as u64).to_le_bytes());
        bytes[program_header_base + 40..program_header_base + 48]
            .copy_from_slice(&(segment.file_size as u64).to_le_bytes());
        bytes[program_header_base + 48..program_header_base + 56]
            .copy_from_slice(&0x1000_u64.to_le_bytes());

        for (data_index, byte) in bytes
            [segment.file_offset..segment.file_offset + segment.file_size]
            .iter_mut()
            .enumerate()
        {
            *byte = ((index * 0x20) + data_index) as u8;
        }
    }

    if let Some(interpreter_bytes) = interpreter_bytes {
        let program_header_base =
            program_header_offset + (segments.len() * ELF64_PROGRAM_HEADER_SIZE);
        bytes[program_header_base..program_header_base + 4].copy_from_slice(&3_u32.to_le_bytes());
        bytes[program_header_base + 4..program_header_base + 8]
            .copy_from_slice(&ELF_SEGMENT_FLAGS_RW.to_le_bytes());
        bytes[program_header_base + 8..program_header_base + 16]
            .copy_from_slice(&(interpreter_offset as u64).to_le_bytes());
        bytes[program_header_base + 16..program_header_base + 24]
            .copy_from_slice(&0x400200_u64.to_le_bytes());
        bytes[program_header_base + 24..program_header_base + 32]
            .copy_from_slice(&0x400200_u64.to_le_bytes());
        bytes[program_header_base + 32..program_header_base + 40]
            .copy_from_slice(&(interpreter_bytes.len() as u64).to_le_bytes());
        bytes[program_header_base + 40..program_header_base + 48]
            .copy_from_slice(&(interpreter_bytes.len() as u64).to_le_bytes());
        bytes[program_header_base + 48..program_header_base + 56]
            .copy_from_slice(&1_u64.to_le_bytes());
        bytes[interpreter_offset..interpreter_offset + interpreter_bytes.len()]
            .copy_from_slice(&interpreter_bytes);
    }

    if dynamic_size > 0 {
        let program_header_base = program_header_offset
            + ((segments.len() + usize::from(options.interpreter.is_some()))
                * ELF64_PROGRAM_HEADER_SIZE);
        let dynamic_virtual_address =
            segments[0].virtual_address + (dynamic_offset - segments[0].file_offset) as u64;
        let dynstr_virtual_address =
            segments[0].virtual_address + (dynstr_offset - segments[0].file_offset) as u64;

        bytes[program_header_base..program_header_base + 4].copy_from_slice(&2_u32.to_le_bytes());
        bytes[program_header_base + 4..program_header_base + 8]
            .copy_from_slice(&ELF_SEGMENT_FLAGS_RW.to_le_bytes());
        bytes[program_header_base + 8..program_header_base + 16]
            .copy_from_slice(&(dynamic_offset as u64).to_le_bytes());
        bytes[program_header_base + 16..program_header_base + 24]
            .copy_from_slice(&dynamic_virtual_address.to_le_bytes());
        bytes[program_header_base + 24..program_header_base + 32]
            .copy_from_slice(&dynamic_virtual_address.to_le_bytes());
        bytes[program_header_base + 32..program_header_base + 40]
            .copy_from_slice(&(dynamic_size as u64).to_le_bytes());
        bytes[program_header_base + 40..program_header_base + 48]
            .copy_from_slice(&(dynamic_size as u64).to_le_bytes());
        bytes[program_header_base + 48..program_header_base + 56]
            .copy_from_slice(&8_u64.to_le_bytes());

        for (index, string_offset) in needed_library_offsets.iter().enumerate() {
            let entry_base = dynamic_offset + (index * 16);
            bytes[entry_base..entry_base + 8].copy_from_slice(&1_i64.to_le_bytes());
            bytes[entry_base + 8..entry_base + 16]
                .copy_from_slice(&(*string_offset as u64).to_le_bytes());
        }

        let strtab_entry_base = dynamic_offset + (options.needed_libraries.len() * 16);
        bytes[strtab_entry_base..strtab_entry_base + 8].copy_from_slice(&5_i64.to_le_bytes());
        bytes[strtab_entry_base + 8..strtab_entry_base + 16]
            .copy_from_slice(&dynstr_virtual_address.to_le_bytes());

        let strsz_entry_base = strtab_entry_base + 16;
        bytes[strsz_entry_base..strsz_entry_base + 8].copy_from_slice(&10_i64.to_le_bytes());
        bytes[strsz_entry_base + 8..strsz_entry_base + 16]
            .copy_from_slice(&(dynstr_size as u64).to_le_bytes());

        let null_entry_base = strsz_entry_base + 16;
        bytes[null_entry_base..null_entry_base + 16].fill(0);

        let mut cursor = dynstr_offset + 1;
        for library in options.needed_libraries {
            let library_bytes = library.as_bytes();
            bytes[cursor..cursor + library_bytes.len()].copy_from_slice(library_bytes);
            cursor += library_bytes.len() + 1;
        }
    }

    bytes
}

pub(crate) fn minimal_elf32_sample() -> Vec<u8> {
    let header_size = 52usize;
    let program_header_size = 32usize;
    let program_header_offset = header_size;
    let load_offset = 0x80usize;
    let load_size = 0x20usize;
    let section_header_offset = load_offset + load_size;
    let mut bytes = vec![0_u8; section_header_offset + ELF32_SECTION_HEADER_SIZE];

    bytes[0..4].copy_from_slice(ELF_MAGIC);
    bytes[4] = ELF_CLASS_32;
    bytes[5] = ELF_DATA_LSB;
    bytes[6] = ELF_VERSION_CURRENT;
    bytes[7] = ELF_OS_ABI_SYSV;
    bytes[16..18].copy_from_slice(&ELF_TYPE_EXECUTABLE.to_le_bytes());
    bytes[18..20].copy_from_slice(&ELF_MACHINE_X86.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[24..28].copy_from_slice(&0x0804_8000_u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&(program_header_offset as u32).to_le_bytes());
    bytes[32..36].copy_from_slice(&(section_header_offset as u32).to_le_bytes());
    bytes[36..40].copy_from_slice(&0_u32.to_le_bytes());
    bytes[40..42].copy_from_slice(&(header_size as u16).to_le_bytes());
    bytes[42..44].copy_from_slice(&(program_header_size as u16).to_le_bytes());
    bytes[44..46].copy_from_slice(&1_u16.to_le_bytes());
    bytes[46..48].copy_from_slice(&(ELF32_SECTION_HEADER_SIZE as u16).to_le_bytes());
    bytes[48..50].copy_from_slice(&1_u16.to_le_bytes());
    bytes[50..52].copy_from_slice(&0_u16.to_le_bytes());

    bytes[program_header_offset..program_header_offset + 4]
        .copy_from_slice(&ELF_PROGRAM_HEADER_LOAD.to_le_bytes());
    bytes[program_header_offset + 4..program_header_offset + 8]
        .copy_from_slice(&(load_offset as u32).to_le_bytes());
    bytes[program_header_offset + 8..program_header_offset + 12]
        .copy_from_slice(&0x0804_8000_u32.to_le_bytes());
    bytes[program_header_offset + 12..program_header_offset + 16]
        .copy_from_slice(&0x0804_8000_u32.to_le_bytes());
    bytes[program_header_offset + 16..program_header_offset + 20]
        .copy_from_slice(&(load_size as u32).to_le_bytes());
    bytes[program_header_offset + 20..program_header_offset + 24]
        .copy_from_slice(&(load_size as u32).to_le_bytes());
    bytes[program_header_offset + 24..program_header_offset + 28]
        .copy_from_slice(&ELF_SEGMENT_FLAGS_RX.to_le_bytes());
    bytes[program_header_offset + 28..program_header_offset + 32]
        .copy_from_slice(&0x1000_u32.to_le_bytes());

    for (index, byte) in bytes[load_offset..load_offset + load_size]
        .iter_mut()
        .enumerate()
    {
        *byte = (index & 0xff) as u8;
    }

    bytes
}

pub(crate) fn truncated_elf64_sample() -> Vec<u8> {
    let mut bytes = minimal_elf64_sample();
    bytes.truncate(80);
    bytes
}
