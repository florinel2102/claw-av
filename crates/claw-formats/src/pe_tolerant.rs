use crate::domain::{PeImport, PeMetadata, PeResource, PeSection, PeSource, PeVersionInfo};
use pelite::image::IMAGE_DATA_DIRECTORY;
use pelite::resources::{Directory, Entry, Name};

const DOS_MAGIC: &[u8; 2] = b"MZ";
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const DOS_LFANEW_OFFSET: usize = 0x3c;
const COFF_HEADER_SIZE: usize = 20;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const SECTION_HEADER_SIZE: usize = 40;

pub(super) fn parse_pe_metadata_bytes(bytes: &[u8]) -> Option<PeMetadata> {
    if bytes.len() < DOS_LFANEW_OFFSET + 4 || &bytes[..2] != DOS_MAGIC {
        return None;
    }

    let pe_offset = read_u32_le(bytes, DOS_LFANEW_OFFSET)? as usize;
    if bytes.get(pe_offset..pe_offset + PE_SIGNATURE.len()) != Some(PE_SIGNATURE.as_slice()) {
        return None;
    }

    let coff_offset = pe_offset + PE_SIGNATURE.len();
    let machine = read_u16_le(bytes, coff_offset)?;
    let number_of_sections = read_u16_le(bytes, coff_offset + 2)? as usize;
    let timestamp = read_u32_le(bytes, coff_offset + 4)?;
    let size_of_optional_header = read_u16_le(bytes, coff_offset + 16)? as usize;

    let optional_header_offset = coff_offset + COFF_HEADER_SIZE;
    let optional_header_end = optional_header_offset + size_of_optional_header;
    if bytes.len() < optional_header_end {
        return None;
    }

    let optional_magic = read_u16_le(bytes, optional_header_offset)?;
    let format = optional_header_format(optional_magic)?;
    let entry_point = read_u32_le(bytes, optional_header_offset + 16)?;
    let sections = parse_sections(bytes, optional_header_end, number_of_sections);
    let (has_resources, resources, version_info) =
        parse_resources_and_version_info(bytes, optional_magic, &sections);
    let imports = parse_imports(bytes, optional_magic, &sections);
    let (overlay_offset, overlay_size) = parse_overlay(bytes, &sections);

    Some(PeMetadata {
        source: PeSource::Tolerant,
        format: format.to_owned(),
        architecture: machine_label(machine),
        timestamp,
        entry_point,
        has_resources,
        resources,
        overlay_offset,
        overlay_size,
        version_info,
        sections,
        imports,
    })
}

pub(super) fn enrich_metadata(bytes: &[u8], metadata: &mut PeMetadata) {
    let Some(optional_magic) = optional_magic(bytes) else {
        return;
    };

    let (has_resources, resources, version_info) =
        parse_resources_and_version_info(bytes, optional_magic, &metadata.sections);
    metadata.has_resources = has_resources;
    metadata.resources = resources;
    metadata.version_info = version_info;
    metadata.imports = parse_imports(bytes, optional_magic, &metadata.sections);
}

pub(super) fn parse_overlay(bytes: &[u8], sections: &[PeSection]) -> (Option<u32>, u32) {
    let Some(section_end) = sections
        .iter()
        .filter_map(|section| section.raw_offset.checked_add(section.raw_size))
        .max()
    else {
        return (None, 0);
    };

    if section_end == 0 {
        return (None, 0);
    }

    let Ok(file_len) = u32::try_from(bytes.len()) else {
        return (Some(section_end), u32::MAX.saturating_sub(section_end));
    };

    if file_len <= section_end {
        (None, 0)
    } else {
        (Some(section_end), file_len - section_end)
    }
}

fn optional_magic(bytes: &[u8]) -> Option<u16> {
    let optional_header_offset = optional_header_offset(bytes)?;
    read_u16_le(bytes, optional_header_offset)
}

fn parse_sections(bytes: &[u8], offset: usize, count: usize) -> Vec<PeSection> {
    let mut sections = Vec::new();

    for index in 0..count {
        let section_offset = offset + index * SECTION_HEADER_SIZE;
        let Some(header) = bytes.get(section_offset..section_offset + SECTION_HEADER_SIZE) else {
            break;
        };

        let name = parse_section_name(&header[..8]);
        let Some(virtual_size) = read_u32_le(header, 8) else {
            break;
        };
        let Some(virtual_address) = read_u32_le(header, 12) else {
            break;
        };
        let Some(raw_size) = read_u32_le(header, 16) else {
            break;
        };
        let Some(raw_offset) = read_u32_le(header, 20) else {
            break;
        };
        let Some(characteristics) = read_u32_le(header, 36) else {
            break;
        };

        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics,
        });
    }

    sections
}

fn parse_imports(bytes: &[u8], optional_magic: u16, sections: &[PeSection]) -> Vec<PeImport> {
    let Some(optional_header_offset) = optional_header_offset(bytes) else {
        return Vec::new();
    };
    let Some(data_directory_offset) =
        optional_header_data_directory_offset(optional_header_offset, optional_magic)
    else {
        return Vec::new();
    };
    let Some(import_directory_rva) = read_u32_le(bytes, data_directory_offset + 8) else {
        return Vec::new();
    };
    let Some(import_directory_size) = read_u32_le(bytes, data_directory_offset + 12) else {
        return Vec::new();
    };

    if import_directory_rva == 0 || import_directory_size == 0 {
        return Vec::new();
    }

    let Some(mut descriptor_offset) = rva_to_offset(import_directory_rva, sections) else {
        return Vec::new();
    };
    let mut parsed = Vec::new();
    let descriptor_limit = descriptor_offset.saturating_add(import_directory_size as usize);

    while descriptor_offset + IMPORT_DESCRIPTOR_SIZE <= bytes.len()
        && descriptor_offset < descriptor_limit
    {
        let Some(original_first_thunk) = read_u32_le(bytes, descriptor_offset) else {
            break;
        };
        let Some(name_rva) = read_u32_le(bytes, descriptor_offset + 12) else {
            break;
        };
        let Some(first_thunk) = read_u32_le(bytes, descriptor_offset + 16) else {
            break;
        };

        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }

        let Some(name_offset) = rva_to_offset(name_rva, sections) else {
            break;
        };
        let Some(library) = read_c_string(bytes, name_offset) else {
            break;
        };

        let thunk_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };

        parsed.extend(parse_import_names(
            bytes,
            thunk_rva,
            optional_magic,
            sections,
            &library,
        ));
        descriptor_offset += IMPORT_DESCRIPTOR_SIZE;
    }

    parsed
}

fn parse_import_names(
    bytes: &[u8],
    thunk_rva: u32,
    optional_magic: u16,
    sections: &[PeSection],
    library: &str,
) -> Vec<PeImport> {
    let Some(mut thunk_offset) = rva_to_offset(thunk_rva, sections) else {
        return Vec::new();
    };
    let (thunk_size, ordinal_mask) = match optional_magic {
        PE32_MAGIC => (4, 1_u64 << 31),
        PE32_PLUS_MAGIC => (8, 1_u64 << 63),
        _ => return Vec::new(),
    };
    let mut imports = Vec::new();

    loop {
        let Some(entry) = read_thunk_value(bytes, thunk_offset, thunk_size) else {
            break;
        };
        if entry == 0 {
            break;
        }

        let name = if entry & ordinal_mask != 0 {
            format!("ordinal:{}", entry & 0xffff)
        } else {
            let Some(name_offset) = rva_to_offset(entry as u32, sections) else {
                break;
            };
            let Some(import_name) = read_c_string(bytes, name_offset + 2) else {
                break;
            };
            import_name
        };

        imports.push(PeImport {
            library: library.to_owned(),
            name,
        });
        thunk_offset += thunk_size;
    }

    imports
}

fn parse_resources_and_version_info(
    bytes: &[u8],
    optional_magic: u16,
    sections: &[PeSection],
) -> (bool, Vec<PeResource>, Option<PeVersionInfo>) {
    let Some(resource_directory) = resource_data_directory(bytes, optional_magic) else {
        return (false, Vec::new(), None);
    };
    let Some(resource_section) = section_for_rva(resource_directory.VirtualAddress, sections)
    else {
        return (true, Vec::new(), None);
    };
    let section_start = resource_section.raw_offset as usize;
    let Some(section_end) = section_start
        .checked_add(resource_section.raw_size as usize)
        .filter(|end| *end <= bytes.len())
    else {
        return (true, Vec::new(), None);
    };

    let resources =
        pelite::resources::Resources::new(&bytes[section_start..section_end], &resource_directory);
    let mut parsed_resources = Vec::new();
    if let Ok(root) = resources.root() {
        let mut lineage = Vec::with_capacity(3);
        collect_resources(root, &mut lineage, &mut parsed_resources);
    }

    let version_info = resources
        .find_resource(&[Name::VERSION, Name::Id(1)])
        .ok()
        .and_then(parse_version_info_blob);
    (true, parsed_resources, version_info)
}

fn collect_resources<'a>(
    directory: Directory<'a>,
    lineage: &mut Vec<Name<'a>>,
    resources: &mut Vec<PeResource>,
) {
    for child in directory.entries() {
        let Ok(name) = child.name() else {
            continue;
        };
        let Ok(entry) = child.entry() else {
            continue;
        };

        lineage.push(name);
        match entry {
            Entry::Directory(next_directory) => {
                collect_resources(next_directory, lineage, resources)
            }
            Entry::DataEntry(data_entry) if lineage.len() >= 3 => {
                let type_name = lineage[0];
                let resource_name = lineage[1];
                let language_name = lineage[2];
                let image = data_entry.image();

                resources.push(PeResource {
                    type_id: resource_id(type_name),
                    type_name: resource_type_label(type_name),
                    name_id: resource_id(resource_name),
                    name: resource_name_label(resource_name),
                    language_id: resource_id(language_name),
                    language: resource_language_label(language_name),
                    rva: image.OffsetToData,
                    size: image.Size,
                    code_page: image.CodePage,
                });
            }
            Entry::DataEntry(_) => {}
        }
        lineage.pop();
    }
}

fn parse_version_info_blob(bytes: &[u8]) -> Option<PeVersionInfo> {
    let root = parse_version_block(bytes, 0, bytes.len())?;
    if root.key != "VS_VERSION_INFO" {
        return None;
    }

    let mut version_info = parse_fixed_version_info(bytes, &root).unwrap_or_default();

    for child in iter_version_children(bytes, &root) {
        if child.key == "StringFileInfo" {
            parse_string_file_info(bytes, &child, &mut version_info);
        }
    }

    Some(version_info)
}

fn parse_fixed_version_info(bytes: &[u8], block: &VersionBlock) -> Option<PeVersionInfo> {
    if block.value_length < 52 {
        return None;
    }

    let value_end = block.value_offset.checked_add(block.value_length)?;
    let value = bytes.get(block.value_offset..value_end)?;
    if read_u32_le(value, 0)? != 0xFEEF_04BD {
        return None;
    }

    Some(PeVersionInfo {
        file_version: Some(format_version_quad(
            read_u32_le(value, 8)?,
            read_u32_le(value, 12)?,
        )),
        product_version: Some(format_version_quad(
            read_u32_le(value, 16)?,
            read_u32_le(value, 20)?,
        )),
        ..PeVersionInfo::default()
    })
}

fn parse_string_file_info(bytes: &[u8], block: &VersionBlock, version_info: &mut PeVersionInfo) {
    for table in iter_version_children(bytes, block) {
        for entry in iter_version_children(bytes, &table) {
            let Some(value) = parse_version_string_value(bytes, &entry) else {
                continue;
            };

            match entry.key.as_str() {
                "CompanyName" => version_info.company_name = Some(value),
                "FileDescription" => version_info.file_description = Some(value),
                "ProductName" => version_info.product_name = Some(value),
                "OriginalFilename" => version_info.original_filename = Some(value),
                "InternalName" => version_info.internal_name = Some(value),
                "FileVersion" if version_info.file_version.is_none() => {
                    version_info.file_version = Some(value)
                }
                "ProductVersion" if version_info.product_version.is_none() => {
                    version_info.product_version = Some(value)
                }
                _ => {}
            }
        }
    }
}

fn parse_version_string_value(bytes: &[u8], block: &VersionBlock) -> Option<String> {
    if block.value_type != 1 || block.value_length == 0 {
        return None;
    }

    let value_end = block.value_offset.checked_add(block.value_length * 2)?;
    let value = bytes.get(block.value_offset..value_end)?;
    let mut units = Vec::new();
    for chunk in value.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }

    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

fn parse_version_block(bytes: &[u8], offset: usize, limit: usize) -> Option<VersionBlock> {
    let length = usize::from(read_u16_le(bytes, offset)?);
    if length == 0 {
        return None;
    }

    let end = offset.checked_add(length)?;
    if end > limit {
        return None;
    }

    let value_length = usize::from(read_u16_le(bytes, offset + 2)?);
    let value_type = read_u16_le(bytes, offset + 4)?;
    let (key, key_end) = read_utf16z(bytes, offset + 6, end)?;
    let value_offset = align_up(key_end, 4);
    let raw_value_length = if value_type == 1 {
        value_length.checked_mul(2)?
    } else {
        value_length
    };
    let children_offset = align_up(value_offset.checked_add(raw_value_length)?, 4);

    Some(VersionBlock {
        length,
        end,
        value_length: raw_value_length,
        value_type,
        key,
        value_offset,
        children_offset,
    })
}

fn iter_version_children(bytes: &[u8], block: &VersionBlock) -> Vec<VersionBlock> {
    let mut children = Vec::new();
    let mut cursor = block.children_offset;

    while cursor + 2 <= block.end {
        let Some(child_length) = read_u16_le(bytes, cursor).map(usize::from) else {
            break;
        };
        if child_length == 0 {
            break;
        }

        let Some(child) = parse_version_block(bytes, cursor, block.end) else {
            break;
        };
        let Some(next_cursor) = cursor.checked_add(child.length) else {
            break;
        };
        cursor = align_up(next_cursor, 4);
        children.push(child);
    }

    children
}

fn optional_header_offset(bytes: &[u8]) -> Option<usize> {
    let pe_offset = read_u32_le(bytes, DOS_LFANEW_OFFSET)? as usize;
    Some(pe_offset + PE_SIGNATURE.len() + COFF_HEADER_SIZE)
}

fn optional_header_data_directory_offset(
    optional_header_offset: usize,
    magic: u16,
) -> Option<usize> {
    match magic {
        PE32_MAGIC => Some(optional_header_offset + 96),
        PE32_PLUS_MAGIC => Some(optional_header_offset + 112),
        _ => None,
    }
}

fn optional_header_format(magic: u16) -> Option<&'static str> {
    match magic {
        PE32_MAGIC => Some("PE32"),
        PE32_PLUS_MAGIC => Some("PE32+"),
        _ => None,
    }
}

fn resource_data_directory(bytes: &[u8], optional_magic: u16) -> Option<IMAGE_DATA_DIRECTORY> {
    let optional_header_offset = optional_header_offset(bytes)?;
    let data_directory_offset =
        optional_header_data_directory_offset(optional_header_offset, optional_magic)?;
    let resource_rva = read_u32_le(bytes, data_directory_offset + 16)?;
    let resource_size = read_u32_le(bytes, data_directory_offset + 20)?;

    (resource_rva != 0 && resource_size != 0).then_some(IMAGE_DATA_DIRECTORY {
        VirtualAddress: resource_rva,
        Size: resource_size,
    })
}

fn section_for_rva(rva: u32, sections: &[PeSection]) -> Option<&PeSection> {
    sections.iter().find(|section| section.contains_rva(rva))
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
        0x014c => String::from("x86"),
        0x8664 => String::from("x86_64"),
        0x01c0 | 0x01c4 => String::from("arm"),
        0xaa64 => String::from("arm64"),
        _ => format!("unknown(0x{machine:04x})"),
    }
}

fn resource_id(name: Name<'_>) -> Option<u32> {
    match name {
        Name::Id(id) => Some(id),
        Name::Wide(_) | Name::Str(_) => None,
    }
}

fn resource_type_label(name: Name<'_>) -> String {
    match name {
        Name::Id(id) => known_resource_type_name(id)
            .map(str::to_owned)
            .unwrap_or_else(|| id.to_string()),
        Name::Wide(words) => String::from_utf16_lossy(words),
        Name::Str(value) => value.to_owned(),
    }
}

fn resource_name_label(name: Name<'_>) -> String {
    match name {
        Name::Id(id) => id.to_string(),
        Name::Wide(words) => String::from_utf16_lossy(words),
        Name::Str(value) => value.to_owned(),
    }
}

fn resource_language_label(name: Name<'_>) -> String {
    match name {
        Name::Id(id) => format!("0x{id:04x}"),
        Name::Wide(words) => String::from_utf16_lossy(words),
        Name::Str(value) => value.to_owned(),
    }
}

fn known_resource_type_name(resource_type_id: u32) -> Option<&'static str> {
    match resource_type_id {
        1 => Some("CURSOR"),
        2 => Some("BITMAP"),
        3 => Some("ICON"),
        4 => Some("MENU"),
        5 => Some("DIALOG"),
        6 => Some("STRING"),
        7 => Some("FONTDIR"),
        8 => Some("FONT"),
        9 => Some("ACCELERATOR"),
        10 => Some("RCDATA"),
        11 => Some("MESSAGETABLE"),
        12 => Some("GROUP_CURSOR"),
        14 => Some("GROUP_ICON"),
        16 => Some("VERSION"),
        24 => Some("MANIFEST"),
        _ => None,
    }
}

fn read_utf16z(bytes: &[u8], offset: usize, limit: usize) -> Option<(String, usize)> {
    let mut cursor = offset;
    let mut units = Vec::new();

    while cursor + 2 <= limit {
        let unit = read_u16_le(bytes, cursor)?;
        cursor += 2;
        if unit == 0 {
            return Some((String::from_utf16_lossy(&units), cursor));
        }
        units.push(unit);
    }

    None
}

fn format_version_quad(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff)
}

fn align_up(value: usize, alignment: usize) -> usize {
    let remainder = value % alignment;
    if remainder == 0 {
        value
    } else {
        value + (alignment - remainder)
    }
}

#[derive(Debug, Clone)]
struct VersionBlock {
    length: usize,
    end: usize,
    value_length: usize,
    value_type: u16,
    key: String,
    value_offset: usize,
    children_offset: usize,
}

fn rva_to_offset(rva: u32, sections: &[PeSection]) -> Option<usize> {
    for section in sections {
        let span = section.raw_size.max(section.virtual_size).max(1);
        let section_start = section.virtual_address;
        let section_end = section_start.checked_add(span)?;
        if (section_start..section_end).contains(&rva) {
            let delta = rva.checked_sub(section_start)?;
            let raw_offset = section.raw_offset.checked_add(delta)?;
            return Some(raw_offset as usize);
        }
    }

    None
}

fn read_c_string(bytes: &[u8], offset: usize) -> Option<String> {
    let tail = bytes.get(offset..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).to_string())
}

fn read_thunk_value(bytes: &[u8], offset: usize, size: usize) -> Option<u64> {
    match size {
        4 => read_u32_le(bytes, offset).map(u64::from),
        8 => read_u64_le(bytes, offset),
        _ => None,
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
