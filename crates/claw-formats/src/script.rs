// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0

pub fn decode_text_bytes(bytes: &[u8]) -> String {
    if let Some(stripped) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(stripped).into_owned();
    }

    if let Some(stripped) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(stripped, true);
    }

    if let Some(stripped) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(stripped, false);
    }

    match String::from_utf8(bytes.to_vec()) {
        Ok(text) => text,
        Err(_) if looks_like_utf16_le(bytes) => decode_utf16(bytes, true),
        Err(_) if looks_like_utf16_be(bytes) => decode_utf16(bytes, false),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn looks_like_utf16_le(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && count_nuls(bytes, 1) >= 2
}

fn looks_like_utf16_be(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && count_nuls(bytes, 0) >= 2
}

fn count_nuls(bytes: &[u8], offset: usize) -> usize {
    bytes
        .iter()
        .skip(offset)
        .step_by(2)
        .take(8)
        .filter(|byte| **byte == 0)
        .count()
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let units = bytes
        .chunks_exact(2)
        .map(|chunk| {
            if little_endian {
                u16::from_le_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], chunk[1]])
            }
        })
        .collect::<Vec<_>>();

    String::from_utf16_lossy(&units)
}
