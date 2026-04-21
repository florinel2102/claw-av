// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub(super) fn push_unique(values: &mut Vec<String>, value: String) {
    if !value.is_empty() && !values.contains(&value) {
        values.push(value);
    }
}

pub(super) fn push_unique_marker(markers: &mut Vec<&'static str>, marker: &'static str) {
    if !markers.contains(&marker) {
        markers.push(marker);
    }
}

pub(super) fn normalize_template_fragment(fragment: &str) -> String {
    fragment
        .trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && !ch.is_whitespace())
        .to_ascii_lowercase()
}

pub(super) fn decode_base64(encoded: &str) -> Option<String> {
    let mut sextets = Vec::new();
    for ch in encoded.chars() {
        match ch {
            'A'..='Z' => sextets.push(ch as u8 - b'A'),
            'a'..='z' => sextets.push(ch as u8 - b'a' + 26),
            '0'..='9' => sextets.push(ch as u8 - b'0' + 52),
            '+' => sextets.push(62),
            '/' => sextets.push(63),
            '=' => break,
            c if c.is_whitespace() => continue,
            _ => return None,
        }
    }
    if sextets.is_empty() || sextets.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < sextets.len() {
        let a = sextets[i];
        let b = sextets[i + 1];
        let c = sextets.get(i + 2).copied();
        let d = sextets.get(i + 3).copied();
        out.push((a << 2) | (b >> 4));
        if let Some(c) = c {
            out.push((b << 4) | (c >> 2));
            if let Some(d) = d {
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    String::from_utf8(out).ok()
}
