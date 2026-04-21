// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0

pub(crate) fn decode_text_bytes(bytes: &[u8]) -> String {
    claw_formats::script::decode_text_bytes(bytes)
}
