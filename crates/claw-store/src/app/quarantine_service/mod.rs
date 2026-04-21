// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod access;
mod lifecycle;
mod shared;

pub(crate) use access::{
    export_quarantine_entry_with_config, list_quarantine_audit_entries_with_config,
    list_quarantine_entries_with_config, list_quarantine_entries_with_filter_with_config,
    load_quarantine_counts_with_config, load_quarantine_entry_with_config,
    with_quarantine_entry_artifact_with_config,
};
pub(crate) use lifecycle::{
    delete_quarantine_entry_with_config, quarantine_scan_target_report_with_config,
    restore_quarantine_entry_with_config, update_quarantine_last_rescan_with_config,
};
#[cfg(test)]
pub(crate) use lifecycle::{finalize_deletion, finalize_restore};
