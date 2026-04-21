// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod decrypt;
mod encrypt;
mod shared;

pub(crate) use decrypt::{decrypt_container_to_path, read_container_header, verify_container};
pub(crate) use encrypt::encrypt_file_to_container;

/// Returns the neutralized on-disk extension for quarantined artifacts.
pub(crate) fn container_extension() -> &'static str {
    "clawq"
}

#[cfg(test)]
mod tests;
