// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod json;
mod quarantine;
mod rules;
mod signatures;
mod terminal;

pub(crate) use json::render_json;
pub(crate) use quarantine::{
    render_delete_result, render_export_result, render_quarantine_list, render_quarantine_summary,
    render_rescan_result, render_restore_result,
};
pub(crate) use rules::render_rules_validation;
pub(crate) use signatures::render_signature_import_result;
pub(crate) use terminal::{ReportVerbosity, render_terminal};

#[cfg(test)]
mod tests;
