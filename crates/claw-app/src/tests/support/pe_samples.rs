const TEST_SECTION_CHARACTERISTICS_TEXT: u32 = 0x6000_0020;
const TEST_SECTION_CHARACTERISTICS_RDATA: u32 = 0x4000_0040;
const TEST_SECTION_CHARACTERISTICS_DATA: u32 = 0xC000_0040;
const TEST_VALID_PE_TIMESTAMP: u32 = 1_704_067_200;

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

fn write_section_header(
    bytes: &mut [u8],
    offset: usize,
    name: &str,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
) {
    let name_bytes = name.as_bytes();
    bytes[offset..offset + 8].fill(0);
    bytes[offset..offset + name_bytes.len().min(8)]
        .copy_from_slice(&name_bytes[..name_bytes.len().min(8)]);
    bytes[offset + 8..offset + 12].copy_from_slice(&virtual_size.to_le_bytes());
    bytes[offset + 12..offset + 16].copy_from_slice(&virtual_address.to_le_bytes());
    bytes[offset + 16..offset + 20].copy_from_slice(&size_of_raw_data.to_le_bytes());
    bytes[offset + 20..offset + 24].copy_from_slice(&pointer_to_raw_data.to_le_bytes());
    bytes[offset + 36..offset + 40].copy_from_slice(&characteristics.to_le_bytes());
}

fn align_up(value: usize, alignment: usize) -> usize {
    let remainder = value % alignment;
    if remainder == 0 {
        value
    } else {
        value + (alignment - remainder)
    }
}
