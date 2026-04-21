// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{MachoMetadata, MachoSegment, MachoSlice, MachoSource};
use goblin::mach::{
    Mach, SingleArch, constants::cputype::get_arch_name_from_types, header, load_command,
};

pub(super) fn parse_macho_metadata_bytes(bytes: &[u8]) -> Option<MachoMetadata> {
    let mach = Mach::parse(bytes).ok()?;

    match mach {
        Mach::Binary(binary) => Some(MachoMetadata {
            source: MachoSource::Strict,
            is_universal: false,
            slices: vec![build_slice_from_binary(&binary, 0, bytes.len() as u64)],
        }),
        Mach::Fat(fat) => {
            let mut slices = Vec::new();

            for (arch_result, entry_result) in fat.iter_arches().zip((&fat).into_iter()) {
                let arch = arch_result.ok()?;
                let entry = entry_result.ok()?;
                let SingleArch::MachO(binary) = entry else {
                    continue;
                };

                slices.push(build_slice_from_binary(
                    &binary,
                    u64::from(arch.offset),
                    u64::from(arch.size),
                ));
            }

            if slices.is_empty() {
                return None;
            }

            Some(MachoMetadata {
                source: MachoSource::Strict,
                is_universal: true,
                slices,
            })
        }
    }
}

fn build_slice_from_binary(
    binary: &goblin::mach::MachO<'_>,
    file_offset: u64,
    file_size: u64,
) -> MachoSlice {
    let architecture =
        get_arch_name_from_types(binary.header.cputype(), binary.header.cpusubtype())
            .unwrap_or("unknown")
            .to_owned();
    let segments = binary
        .segments
        .iter()
        .map(|segment| MachoSegment {
            name: segment.name().unwrap_or("unknown").to_owned(),
            virtual_address: segment.vmaddr,
            virtual_size: segment.vmsize,
            file_offset: segment.fileoff,
            file_size: segment.filesize,
            max_protection: segment.maxprot,
            initial_protection: segment.initprot,
        })
        .collect();

    MachoSlice {
        architecture,
        endianness: if binary.little_endian {
            String::from("little-endian")
        } else {
            String::from("big-endian")
        },
        file_type: header::filetype_to_str(binary.header.filetype).to_ascii_lowercase(),
        is_64: binary.is_64,
        file_offset,
        file_size,
        entry_point: binary.entry,
        has_main_entry_command: binary
            .load_commands
            .iter()
            .any(|command| matches!(command.command, load_command::CommandVariant::Main(_))),
        old_style_entry: binary.old_style_entry,
        has_code_signature: binary.load_commands.iter().any(|command| {
            matches!(
                command.command,
                load_command::CommandVariant::CodeSignature(_)
            )
        }),
        dylibs: binary
            .libs
            .iter()
            .skip(1)
            .map(|library| (*library).to_owned())
            .collect(),
        segments,
    }
}
