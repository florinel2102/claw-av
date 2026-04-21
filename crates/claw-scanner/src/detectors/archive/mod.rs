// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod encrypted_entries;
mod high_entry_count;

pub(crate) use encrypted_entries::ArchiveEncryptedEntriesDetector;
pub(crate) use high_entry_count::ArchiveHighEntryCountDetector;
