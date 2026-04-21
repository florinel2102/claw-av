// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use chrono::Utc;

const TEST_SECTION_CHARACTERISTICS_TEXT: u32 = 0x6000_0020;
const TEST_SECTION_CHARACTERISTICS_RDATA: u32 = 0x4000_0040;
const TEST_SECTION_CHARACTERISTICS_DATA: u32 = 0xC000_0040;
const TEST_SECTION_CHARACTERISTICS_EXECUTABLE_DATA: u32 = 0x6000_0040;
const TEST_SECTION_CHARACTERISTICS_RWX: u32 = 0xE000_0040;
const TEST_VALID_PE_TIMESTAMP: u32 = 1_704_067_200; // 2024-01-01 00:00:00 UTC
const RT_VERSION_TEST_ID: u32 = 16;

pub(crate) struct TestVersionInfoSpec {
    file_version: [u16; 4],
    product_version: [u16; 4],
    company_name: Option<&'static str>,
    file_description: Option<&'static str>,
    product_name: Option<&'static str>,
    original_filename: Option<&'static str>,
    internal_name: Option<&'static str>,
}

impl TestVersionInfoSpec {
    pub(crate) fn valid() -> Self {
        Self {
            file_version: [1, 2, 3, 4],
            product_version: [1, 2, 3, 4],
            company_name: Some("Claw Labs"),
            file_description: Some("Claw Test Application"),
            product_name: Some("Claw Test App"),
            original_filename: Some("claw-test.exe"),
            internal_name: Some("claw-test"),
        }
    }

    pub(crate) fn suspicious() -> Self {
        Self {
            file_version: [0, 0, 0, 0],
            product_version: [0, 0, 0, 0],
            company_name: Some("Test"),
            file_description: Some("Sample"),
            product_name: Some("Example"),
            original_filename: None,
            internal_name: Some("todo"),
        }
    }
}

pub(crate) fn minimal_pe_sample() -> Vec<u8> {
    let pe_offset = 0x80usize;
    let optional_header_size = 0xF0usize;
    let optional_header_offset = pe_offset + 4 + 20;
    let sections_offset = optional_header_offset + optional_header_size;
    let mut bytes = vec![0_u8; 0x0c00];

    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

    let coff_offset = pe_offset + 4;
    bytes[coff_offset..coff_offset + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[coff_offset + 2..coff_offset + 4].copy_from_slice(&2_u16.to_le_bytes());
    bytes[coff_offset + 4..coff_offset + 8].copy_from_slice(&TEST_VALID_PE_TIMESTAMP.to_le_bytes());
    bytes[coff_offset + 16..coff_offset + 18]
        .copy_from_slice(&(optional_header_size as u16).to_le_bytes());
    bytes[coff_offset + 18..coff_offset + 20].copy_from_slice(&0x2022_u16.to_le_bytes());

    bytes[optional_header_offset..optional_header_offset + 2]
        .copy_from_slice(&0x20b_u16.to_le_bytes());
    bytes[optional_header_offset + 16..optional_header_offset + 20]
        .copy_from_slice(&0x1000_u32.to_le_bytes());

    write_section_header(
        &mut bytes,
        sections_offset,
        ".text",
        0x1000,
        0x1000,
        0x600,
        0x200,
        TEST_SECTION_CHARACTERISTICS_TEXT,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 40,
        ".rdata",
        0x800,
        0x2000,
        0x400,
        0x800,
        TEST_SECTION_CHARACTERISTICS_RDATA,
    );

    bytes
}

pub(crate) fn minimal_pe_with_imports_sample(imports: &[&str]) -> Vec<u8> {
    let pe_offset = 0x80usize;
    let optional_header_size = 0xF0usize;
    let optional_header_offset = pe_offset + 4 + 20;
    let sections_offset = optional_header_offset + optional_header_size;
    let section_count = 3usize;
    let idata_raw_offset = 0x0c00usize;
    let mut bytes = vec![0_u8; 0x1000];

    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

    let coff_offset = pe_offset + 4;
    bytes[coff_offset..coff_offset + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[coff_offset + 2..coff_offset + 4].copy_from_slice(&(section_count as u16).to_le_bytes());
    bytes[coff_offset + 4..coff_offset + 8].copy_from_slice(&TEST_VALID_PE_TIMESTAMP.to_le_bytes());
    bytes[coff_offset + 16..coff_offset + 18]
        .copy_from_slice(&(optional_header_size as u16).to_le_bytes());
    bytes[coff_offset + 18..coff_offset + 20].copy_from_slice(&0x2022_u16.to_le_bytes());

    bytes[optional_header_offset..optional_header_offset + 2]
        .copy_from_slice(&0x20b_u16.to_le_bytes());
    bytes[optional_header_offset + 16..optional_header_offset + 20]
        .copy_from_slice(&0x1000_u32.to_le_bytes());

    let import_directory_offset = optional_header_offset + 112 + 8;
    bytes[import_directory_offset..import_directory_offset + 4]
        .copy_from_slice(&0x3000_u32.to_le_bytes());
    bytes[import_directory_offset + 4..import_directory_offset + 8]
        .copy_from_slice(&0x40_u32.to_le_bytes());

    write_section_header(
        &mut bytes,
        sections_offset,
        ".text",
        0x1000,
        0x1000,
        0x600,
        0x200,
        TEST_SECTION_CHARACTERISTICS_TEXT,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 40,
        ".rdata",
        0x800,
        0x2000,
        0x400,
        0x800,
        TEST_SECTION_CHARACTERISTICS_RDATA,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 80,
        ".idata",
        0x1000,
        0x3000,
        0x400,
        idata_raw_offset as u32,
        TEST_SECTION_CHARACTERISTICS_DATA,
    );

    let idata = idata_raw_offset;
    let thunk_entry_count = imports.len() + 1;
    let int_relative_offset = 0x40usize;
    let iat_relative_offset = align_up(int_relative_offset + (thunk_entry_count * 8), 0x10);
    let dll_name_relative_offset = align_up(iat_relative_offset + (thunk_entry_count * 8), 0x10);
    let dll_name = b"KERNEL32.dll\0";
    let mut import_name_relative_offset = align_up(dll_name_relative_offset + dll_name.len(), 0x10);

    bytes[idata..idata + 4]
        .copy_from_slice(&(0x3000_u32 + int_relative_offset as u32).to_le_bytes());
    bytes[idata + 12..idata + 16]
        .copy_from_slice(&(0x3000_u32 + dll_name_relative_offset as u32).to_le_bytes());
    bytes[idata + 16..idata + 20]
        .copy_from_slice(&(0x3000_u32 + iat_relative_offset as u32).to_le_bytes());

    let int_offset = idata + int_relative_offset;
    let iat_offset = idata + iat_relative_offset;
    let dll_name_offset = idata + dll_name_relative_offset;
    bytes[dll_name_offset..dll_name_offset + dll_name.len()].copy_from_slice(dll_name);

    for (index, import_name) in imports.iter().enumerate() {
        let name_offset = idata + import_name_relative_offset;
        let name_rva = 0x3000_u32 + import_name_relative_offset as u32;
        let thunk_offset = int_offset + (index * 8);
        let iat_entry_offset = iat_offset + (index * 8);

        bytes[thunk_offset..thunk_offset + 8].copy_from_slice(&u64::from(name_rva).to_le_bytes());
        bytes[iat_entry_offset..iat_entry_offset + 8]
            .copy_from_slice(&u64::from(name_rva).to_le_bytes());
        bytes[name_offset..name_offset + 2].copy_from_slice(&0_u16.to_le_bytes());
        bytes[name_offset + 2..name_offset + 2 + import_name.len()]
            .copy_from_slice(import_name.as_bytes());
        bytes[name_offset + 2 + import_name.len()] = 0;

        import_name_relative_offset = align_up(
            import_name_relative_offset + 2 + import_name.len() + 1,
            0x10,
        );
    }

    bytes
}

pub(crate) fn pe_sample_with_section_names(section_names: &[&str]) -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    for (index, section_name) in section_names.iter().enumerate() {
        set_section_name(&mut bytes, index, section_name);
    }

    bytes
}

pub(crate) fn pe_sample_with_high_entropy_text_section() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();
    let text_offset = 0x200usize;
    let text_size = 0x600usize;

    for index in 0..text_size {
        bytes[text_offset + index] = (index % 256) as u8;
    }

    bytes
}

pub(crate) fn pe_sample_with_overlay() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    bytes.resize(0x0d20, 0);
    for byte in &mut bytes[0x0c00..] {
        *byte = 0x5a;
    }

    bytes
}

pub(crate) fn pe_sample_with_executable_resource_section() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    set_section_name(&mut bytes, 1, ".rsrc");
    set_section_characteristics(&mut bytes, 1, TEST_SECTION_CHARACTERISTICS_EXECUTABLE_DATA);

    bytes
}

pub(crate) fn pe_sample_with_rwx_loader_section() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    set_section_name(&mut bytes, 1, ".loader");
    set_section_characteristics(&mut bytes, 1, TEST_SECTION_CHARACTERISTICS_RWX);

    bytes
}

pub(crate) fn pe_sample_with_data_entry_point() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    set_section_name(&mut bytes, 1, ".data");
    set_section_characteristics(&mut bytes, 1, TEST_SECTION_CHARACTERISTICS_DATA);
    set_entry_point_rva(&mut bytes, 0x2000);

    bytes
}

pub(crate) fn pe_sample_with_unusual_section_layout() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    set_section_raw_offset(&mut bytes, 0, 0x600);
    set_section_raw_size(&mut bytes, 0, 0x200);
    set_section_raw_offset(&mut bytes, 1, 0x200);
    set_section_raw_size(&mut bytes, 1, 0x200);
    bytes.truncate(0x800);

    bytes
}

pub(crate) fn malformed_pe_sample() -> Vec<u8> {
    let mut bytes = minimal_pe_sample();

    set_entry_point_rva(&mut bytes, 0x5000);

    bytes
}

pub(crate) fn pe_sample_with_compile_timestamp(timestamp: u32) -> Vec<u8> {
    let mut bytes = minimal_pe_sample();
    set_coff_timestamp(&mut bytes, timestamp);
    bytes
}

pub(crate) fn pe_sample_with_version_info(spec: &TestVersionInfoSpec) -> Vec<u8> {
    let resource_blob = build_version_info_resource(spec);
    pe_sample_with_resource_section(RT_VERSION_TEST_ID, &resource_blob, 1200)
}

pub(crate) fn pe_sample_with_non_version_resource() -> Vec<u8> {
    pe_sample_with_resource_section(24, b"manifest", 0)
}

pub(crate) fn minimal_pe_with_ordinal_imports_sample(ordinals: &[u16]) -> Vec<u8> {
    let pe_offset = 0x80usize;
    let optional_header_size = 0xF0usize;
    let optional_header_offset = pe_offset + 4 + 20;
    let sections_offset = optional_header_offset + optional_header_size;
    let section_count = 3usize;
    let idata_raw_offset = 0x0c00usize;
    let mut bytes = vec![0_u8; 0x1000];

    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

    let coff_offset = pe_offset + 4;
    bytes[coff_offset..coff_offset + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[coff_offset + 2..coff_offset + 4].copy_from_slice(&(section_count as u16).to_le_bytes());
    bytes[coff_offset + 4..coff_offset + 8].copy_from_slice(&TEST_VALID_PE_TIMESTAMP.to_le_bytes());
    bytes[coff_offset + 16..coff_offset + 18]
        .copy_from_slice(&(optional_header_size as u16).to_le_bytes());
    bytes[coff_offset + 18..coff_offset + 20].copy_from_slice(&0x2022_u16.to_le_bytes());

    bytes[optional_header_offset..optional_header_offset + 2]
        .copy_from_slice(&0x20b_u16.to_le_bytes());
    bytes[optional_header_offset + 16..optional_header_offset + 20]
        .copy_from_slice(&0x1000_u32.to_le_bytes());

    let import_directory_offset = optional_header_offset + 112 + 8;
    bytes[import_directory_offset..import_directory_offset + 4]
        .copy_from_slice(&0x3000_u32.to_le_bytes());
    bytes[import_directory_offset + 4..import_directory_offset + 8]
        .copy_from_slice(&0x40_u32.to_le_bytes());

    write_section_header(
        &mut bytes,
        sections_offset,
        ".text",
        0x1000,
        0x1000,
        0x600,
        0x200,
        TEST_SECTION_CHARACTERISTICS_TEXT,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 40,
        ".rdata",
        0x800,
        0x2000,
        0x400,
        0x800,
        TEST_SECTION_CHARACTERISTICS_RDATA,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 80,
        ".idata",
        0x1000,
        0x3000,
        0x400,
        idata_raw_offset as u32,
        TEST_SECTION_CHARACTERISTICS_DATA,
    );

    let idata = idata_raw_offset;
    let thunk_entry_count = ordinals.len() + 1;
    let int_relative_offset = 0x40usize;
    let iat_relative_offset = align_up(int_relative_offset + (thunk_entry_count * 8), 0x10);
    let dll_name_relative_offset = align_up(iat_relative_offset + (thunk_entry_count * 8), 0x10);
    let dll_name = b"KERNEL32.dll\0";

    bytes[idata..idata + 4]
        .copy_from_slice(&(0x3000_u32 + int_relative_offset as u32).to_le_bytes());
    bytes[idata + 12..idata + 16]
        .copy_from_slice(&(0x3000_u32 + dll_name_relative_offset as u32).to_le_bytes());
    bytes[idata + 16..idata + 20]
        .copy_from_slice(&(0x3000_u32 + iat_relative_offset as u32).to_le_bytes());

    let int_offset = idata + int_relative_offset;
    let iat_offset = idata + iat_relative_offset;
    let dll_name_offset = idata + dll_name_relative_offset;
    bytes[dll_name_offset..dll_name_offset + dll_name.len()].copy_from_slice(dll_name);

    for (index, ordinal) in ordinals.iter().enumerate() {
        let thunk_value = (1_u64 << 63) | u64::from(*ordinal);
        let thunk_offset = int_offset + (index * 8);
        let iat_entry_offset = iat_offset + (index * 8);

        bytes[thunk_offset..thunk_offset + 8].copy_from_slice(&thunk_value.to_le_bytes());
        bytes[iat_entry_offset..iat_entry_offset + 8].copy_from_slice(&thunk_value.to_le_bytes());
    }

    bytes
}

pub(crate) fn current_unix_timestamp() -> u64 {
    u64::try_from(Utc::now().timestamp()).expect("current unix timestamp")
}

fn write_section_header(
    bytes: &mut [u8],
    offset: usize,
    name: &str,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
) {
    let mut name_bytes = [0_u8; 8];
    let encoded = name.as_bytes();
    let len = encoded.len().min(name_bytes.len());

    name_bytes[..len].copy_from_slice(&encoded[..len]);
    bytes[offset..offset + 8].copy_from_slice(&name_bytes);
    bytes[offset + 8..offset + 12].copy_from_slice(&virtual_size.to_le_bytes());
    bytes[offset + 12..offset + 16].copy_from_slice(&virtual_address.to_le_bytes());
    bytes[offset + 16..offset + 20].copy_from_slice(&raw_size.to_le_bytes());
    bytes[offset + 20..offset + 24].copy_from_slice(&raw_offset.to_le_bytes());
    bytes[offset + 36..offset + 40].copy_from_slice(&characteristics.to_le_bytes());
}

fn set_section_name(bytes: &mut [u8], section_index: usize, name: &str) {
    let offset = section_header_offset(section_index);
    let mut name_bytes = [0_u8; 8];
    let encoded = name.as_bytes();
    let len = encoded.len().min(name_bytes.len());

    name_bytes[..len].copy_from_slice(&encoded[..len]);
    bytes[offset..offset + 8].copy_from_slice(&name_bytes);
}

fn set_section_characteristics(bytes: &mut [u8], section_index: usize, characteristics: u32) {
    let offset = section_header_offset(section_index);
    bytes[offset + 36..offset + 40].copy_from_slice(&characteristics.to_le_bytes());
}

fn set_section_raw_offset(bytes: &mut [u8], section_index: usize, raw_offset: u32) {
    let offset = section_header_offset(section_index);
    bytes[offset + 20..offset + 24].copy_from_slice(&raw_offset.to_le_bytes());
}

fn set_section_raw_size(bytes: &mut [u8], section_index: usize, raw_size: u32) {
    let offset = section_header_offset(section_index);
    bytes[offset + 16..offset + 20].copy_from_slice(&raw_size.to_le_bytes());
}

fn set_entry_point_rva(bytes: &mut [u8], entry_point: u32) {
    let optional_header_offset = 0x80usize + 4 + 20;
    bytes[optional_header_offset + 16..optional_header_offset + 20]
        .copy_from_slice(&entry_point.to_le_bytes());
}

fn set_coff_timestamp(bytes: &mut [u8], timestamp: u32) {
    let coff_offset = 0x80usize + 4;
    bytes[coff_offset + 4..coff_offset + 8].copy_from_slice(&timestamp.to_le_bytes());
}

fn section_header_offset(section_index: usize) -> usize {
    let optional_header_offset = 0x80usize + 4 + 20;
    let sections_offset = optional_header_offset + 0xF0usize;

    sections_offset + (section_index * 40)
}

fn pe_sample_with_resource_section(
    resource_type_id: u32,
    resource_payload: &[u8],
    code_page: u32,
) -> Vec<u8> {
    let pe_offset = 0x80usize;
    let optional_header_size = 0xF0usize;
    let optional_header_offset = pe_offset + 4 + 20;
    let sections_offset = optional_header_offset + optional_header_size;
    let section_count = 3usize;
    let resource_rva = 0x3000_u32;
    let resource_raw_offset = 0x800usize;
    let resource_data_offset = 0x80usize;
    let resource_used_size = align_up(resource_data_offset + resource_payload.len(), 0x10);
    let resource_raw_size = align_up(resource_used_size.max(0x100), 0x200);
    let mut bytes = vec![0_u8; resource_raw_offset + resource_raw_size];

    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

    let coff_offset = pe_offset + 4;
    bytes[coff_offset..coff_offset + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[coff_offset + 2..coff_offset + 4].copy_from_slice(&(section_count as u16).to_le_bytes());
    bytes[coff_offset + 4..coff_offset + 8].copy_from_slice(&TEST_VALID_PE_TIMESTAMP.to_le_bytes());
    bytes[coff_offset + 16..coff_offset + 18]
        .copy_from_slice(&(optional_header_size as u16).to_le_bytes());
    bytes[coff_offset + 18..coff_offset + 20].copy_from_slice(&0x2022_u16.to_le_bytes());

    bytes[optional_header_offset..optional_header_offset + 2]
        .copy_from_slice(&0x20b_u16.to_le_bytes());
    bytes[optional_header_offset + 16..optional_header_offset + 20]
        .copy_from_slice(&0x1000_u32.to_le_bytes());

    let resource_directory_offset = optional_header_offset + 112 + (2 * 8);
    bytes[resource_directory_offset..resource_directory_offset + 4]
        .copy_from_slice(&resource_rva.to_le_bytes());
    bytes[resource_directory_offset + 4..resource_directory_offset + 8]
        .copy_from_slice(&(resource_used_size as u32).to_le_bytes());

    write_section_header(
        &mut bytes,
        sections_offset,
        ".text",
        0x600,
        0x1000,
        0x200,
        0x200,
        TEST_SECTION_CHARACTERISTICS_TEXT,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 40,
        ".rdata",
        0x400,
        0x2000,
        0x200,
        0x400,
        TEST_SECTION_CHARACTERISTICS_RDATA,
    );
    write_section_header(
        &mut bytes,
        sections_offset + 80,
        ".rsrc",
        resource_used_size as u32,
        resource_rva,
        resource_raw_size as u32,
        resource_raw_offset as u32,
        TEST_SECTION_CHARACTERISTICS_RDATA,
    );

    write_resource_directory_header(&mut bytes, resource_raw_offset, 1);
    write_resource_directory_entry(
        &mut bytes,
        resource_raw_offset + 16,
        resource_type_id,
        0x20,
        true,
    );
    write_resource_directory_header(&mut bytes, resource_raw_offset + 0x20, 1);
    write_resource_directory_entry(&mut bytes, resource_raw_offset + 0x20 + 16, 1, 0x38, true);
    write_resource_directory_header(&mut bytes, resource_raw_offset + 0x38, 1);
    write_resource_directory_entry(
        &mut bytes,
        resource_raw_offset + 0x38 + 16,
        0x0409,
        0x50,
        false,
    );

    let data_entry_offset = resource_raw_offset + 0x50;
    let resource_payload_rva = resource_rva + resource_data_offset as u32;
    bytes[data_entry_offset..data_entry_offset + 4]
        .copy_from_slice(&resource_payload_rva.to_le_bytes());
    bytes[data_entry_offset + 4..data_entry_offset + 8]
        .copy_from_slice(&(resource_payload.len() as u32).to_le_bytes());
    bytes[data_entry_offset + 8..data_entry_offset + 12].copy_from_slice(&code_page.to_le_bytes());

    let payload_offset = resource_raw_offset + resource_data_offset;
    bytes[payload_offset..payload_offset + resource_payload.len()]
        .copy_from_slice(resource_payload);

    bytes
}

fn build_version_info_resource(spec: &TestVersionInfoSpec) -> Vec<u8> {
    let fixed_file_info = build_fixed_file_info(spec.file_version, spec.product_version);
    let file_version_string = format_version_string(spec.file_version);
    let product_version_string = format_version_string(spec.product_version);
    let mut string_entries = vec![
        build_version_string_block("FileVersion", &file_version_string),
        build_version_string_block("ProductVersion", &product_version_string),
    ];

    if let Some(company_name) = spec.company_name {
        string_entries.push(build_version_string_block("CompanyName", company_name));
    }
    if let Some(file_description) = spec.file_description {
        string_entries.push(build_version_string_block(
            "FileDescription",
            file_description,
        ));
    }
    if let Some(product_name) = spec.product_name {
        string_entries.push(build_version_string_block("ProductName", product_name));
    }
    if let Some(original_filename) = spec.original_filename {
        string_entries.push(build_version_string_block(
            "OriginalFilename",
            original_filename,
        ));
    }
    if let Some(internal_name) = spec.internal_name {
        string_entries.push(build_version_string_block("InternalName", internal_name));
    }

    let string_table = build_version_container("040904B0", 0, 1, &[], &string_entries);
    let string_file_info = build_version_container("StringFileInfo", 0, 1, &[], &[string_table]);

    build_version_container(
        "VS_VERSION_INFO",
        fixed_file_info.len() as u16,
        0,
        &fixed_file_info,
        &[string_file_info],
    )
}

fn build_fixed_file_info(file_version: [u16; 4], product_version: [u16; 4]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0xFEEF_04BD_u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000_u32.to_le_bytes());
    bytes.extend_from_slice(&pack_version_pair(file_version[0], file_version[1]).to_le_bytes());
    bytes.extend_from_slice(&pack_version_pair(file_version[2], file_version[3]).to_le_bytes());
    bytes.extend_from_slice(
        &pack_version_pair(product_version[0], product_version[1]).to_le_bytes(),
    );
    bytes.extend_from_slice(
        &pack_version_pair(product_version[2], product_version[3]).to_le_bytes(),
    );
    bytes.extend_from_slice(&0x3f_u32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&0x0004_0004_u32.to_le_bytes());
    bytes.extend_from_slice(&0x0000_0001_u32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes
}

fn build_version_string_block(key: &str, value: &str) -> Vec<u8> {
    let value_bytes = utf16le_z_bytes(value);
    let value_length = value.encode_utf16().count() as u16 + 1;

    build_version_container(key, value_length, 1, &value_bytes, &[])
}

fn build_version_container(
    key: &str,
    value_length: u16,
    value_type: u16,
    value_bytes: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut bytes = vec![0_u8; 6];
    bytes.extend_from_slice(&utf16le_z_bytes(key));
    align_vec(&mut bytes, 4);
    bytes.extend_from_slice(value_bytes);
    align_vec(&mut bytes, 4);
    for child in children {
        align_vec(&mut bytes, 4);
        bytes.extend_from_slice(child);
    }

    let length = bytes.len() as u16;
    bytes[0..2].copy_from_slice(&length.to_le_bytes());
    bytes[2..4].copy_from_slice(&value_length.to_le_bytes());
    bytes[4..6].copy_from_slice(&value_type.to_le_bytes());
    bytes
}

fn write_resource_directory_header(bytes: &mut [u8], offset: usize, id_entries: u16) {
    bytes[offset + 12..offset + 14].copy_from_slice(&0_u16.to_le_bytes());
    bytes[offset + 14..offset + 16].copy_from_slice(&id_entries.to_le_bytes());
}

fn write_resource_directory_entry(
    bytes: &mut [u8],
    offset: usize,
    id: u32,
    target_offset: u32,
    is_directory: bool,
) {
    bytes[offset..offset + 4].copy_from_slice(&id.to_le_bytes());
    let target = if is_directory {
        target_offset | 0x8000_0000
    } else {
        target_offset
    };
    bytes[offset + 4..offset + 8].copy_from_slice(&target.to_le_bytes());
}

fn format_version_string(version: [u16; 4]) -> String {
    format!(
        "{}.{}.{}.{}",
        version[0], version[1], version[2], version[3]
    )
}

fn pack_version_pair(high: u16, low: u16) -> u32 {
    (u32::from(high) << 16) | u32::from(low)
}

fn utf16le_z_bytes(value: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in value.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes
}

fn align_vec(bytes: &mut Vec<u8>, alignment: usize) {
    let padding = (alignment - (bytes.len() % alignment)) % alignment;
    bytes.resize(bytes.len() + padding, 0);
}

fn align_up(value: usize, alignment: usize) -> usize {
    let remainder = value % alignment;
    if remainder == 0 {
        value
    } else {
        value + (alignment - remainder)
    }
}
