// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::{
    io::{Cursor, Write},
    path::{Path, PathBuf},
};
use zip::{
    CompressionMethod, ZipWriter, unstable::write::FileOptionsExt, write::SimpleFileOptions,
};

const TEST_ZIP_CENTRAL_DIRECTORY_SIGNATURE: u32 = 0x0201_4b50;

#[derive(Debug, Clone, Copy)]
pub(crate) struct TestZipEntry<'a> {
    name: &'a str,
    data: &'a [u8],
    encrypted: bool,
    uncompressed_size: Option<u32>,
}

impl<'a> TestZipEntry<'a> {
    pub(crate) fn stored(name: &'a str, data: &'a [u8]) -> Self {
        Self {
            name,
            data,
            encrypted: false,
            uncompressed_size: None,
        }
    }

    pub(crate) fn with_uncompressed_size(mut self, size: u32) -> Self {
        self.uncompressed_size = Some(size);
        self
    }
}

pub(crate) fn build_test_zip_archive(entries: &[TestZipEntry<'_>]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));

    for entry in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let options = if entry.encrypted {
            options.with_deprecated_encryption(b"test-password")
        } else {
            options
        };
        writer
            .start_file(entry.name, options)
            .expect("start test zip entry");
        writer.write_all(entry.data).expect("write test zip entry");
    }

    let mut bytes = writer
        .finish()
        .expect("finish test zip archive")
        .into_inner();
    patch_declared_uncompressed_sizes(&mut bytes, entries);
    bytes
}

pub(crate) fn archive_nested_path(outer_path: &Path, inner_name: &str) -> PathBuf {
    PathBuf::from(format!(
        "{}::{}",
        outer_path.display(),
        inner_name.trim_start_matches('/').replace('\\', "/")
    ))
}

fn patch_declared_uncompressed_sizes(bytes: &mut [u8], entries: &[TestZipEntry<'_>]) {
    let mut local_header_offset = 0_usize;
    for entry in entries {
        let Some(name_length) = read_u16_le(bytes, local_header_offset + 26) else {
            panic!("test zip local header truncated");
        };
        let Some(extra_length) = read_u16_le(bytes, local_header_offset + 28) else {
            panic!("test zip local header truncated");
        };
        let Some(compressed_size) = read_u32_le(bytes, local_header_offset + 18) else {
            panic!("test zip local header truncated");
        };

        if let Some(uncompressed_size) = entry.uncompressed_size {
            write_u32_le(bytes, local_header_offset + 22, uncompressed_size);
        }

        local_header_offset = local_header_offset
            .checked_add(30)
            .and_then(|offset| offset.checked_add(usize::from(name_length)))
            .and_then(|offset| offset.checked_add(usize::from(extra_length)))
            .and_then(|offset| offset.checked_add(compressed_size as usize))
            .expect("test zip local header offset overflow");
    }

    let mut central_directory_offset = local_header_offset;
    for entry in entries {
        let Some(signature) = read_u32_le(bytes, central_directory_offset) else {
            panic!("test zip central directory truncated");
        };
        assert_eq!(
            signature, TEST_ZIP_CENTRAL_DIRECTORY_SIGNATURE,
            "invalid test zip central directory signature"
        );
        let Some(name_length) = read_u16_le(bytes, central_directory_offset + 28) else {
            panic!("test zip central directory truncated");
        };
        let Some(extra_length) = read_u16_le(bytes, central_directory_offset + 30) else {
            panic!("test zip central directory truncated");
        };
        let Some(comment_length) = read_u16_le(bytes, central_directory_offset + 32) else {
            panic!("test zip central directory truncated");
        };

        if let Some(uncompressed_size) = entry.uncompressed_size {
            write_u32_le(bytes, central_directory_offset + 24, uncompressed_size);
        }

        central_directory_offset = central_directory_offset
            .checked_add(46)
            .and_then(|offset| offset.checked_add(usize::from(name_length)))
            .and_then(|offset| offset.checked_add(usize::from(extra_length)))
            .and_then(|offset| offset.checked_add(usize::from(comment_length)))
            .expect("test zip central directory offset overflow");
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

fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
    let target = bytes
        .get_mut(offset..offset + 4)
        .expect("test zip header field should fit");
    target.copy_from_slice(&value.to_le_bytes());
}
