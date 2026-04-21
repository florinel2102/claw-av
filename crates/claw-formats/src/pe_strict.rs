use crate::domain::{PeMetadata, PeSection, PeSource};
use pelite::image;
use pelite::{PeFile, Wrap};

pub(super) fn parse_pe_metadata_bytes(bytes: &[u8]) -> Option<PeMetadata> {
    let pe = PeFile::from_bytes(bytes).ok()?;
    let file_header = pe.file_header();
    let sections = pe
        .section_headers()
        .iter()
        .map(|section| PeSection {
            name: parse_section_name(section.name_bytes()),
            virtual_size: section.VirtualSize,
            virtual_address: section.VirtualAddress,
            raw_size: section.SizeOfRawData,
            raw_offset: section.PointerToRawData,
            characteristics: section.Characteristics,
        })
        .collect();
    let (format, entry_point) = match pe.optional_header() {
        Wrap::T32(optional_header) => ("PE32", optional_header.AddressOfEntryPoint),
        Wrap::T64(optional_header) => ("PE32+", optional_header.AddressOfEntryPoint),
    };

    Some(PeMetadata {
        source: PeSource::Strict,
        format: format.to_owned(),
        architecture: machine_label(file_header.Machine),
        timestamp: file_header.TimeDateStamp,
        entry_point,
        has_resources: false,
        resources: Vec::new(),
        overlay_offset: None,
        overlay_size: 0,
        version_info: None,
        sections,
        imports: Vec::new(),
    })
}

fn parse_section_name(name_bytes: &[u8]) -> String {
    let end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    String::from_utf8_lossy(&name_bytes[..end])
        .trim()
        .to_string()
}

fn machine_label(machine: u16) -> String {
    match machine {
        image::IMAGE_FILE_MACHINE_I386 => String::from("x86"),
        image::IMAGE_FILE_MACHINE_AMD64 => String::from("x86_64"),
        0x01c0 | 0x01c4 => String::from("arm"),
        0xaa64 => String::from("arm64"),
        _ => format!("unknown(0x{machine:04x})"),
    }
}
