// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::terminal::{self, ReportVerbosity};
use claw_app::domain::{QuarantineEntry, QuarantineExportResult, ScanTargetReport};
use std::path::Path;

pub(crate) fn render_quarantine_summary(entries: &[QuarantineEntry]) -> String {
    if entries.is_empty() {
        return String::from("Quarantine\n==========\nNo files were quarantined.");
    }

    let mut output = String::from("Quarantine\n==========\n");
    output.push_str(&format!("Stored: {}\n", entries.len()));
    for entry in entries {
        output.push_str(&format!(
            "- {} [{} | score {} | status {}]\n  Source: {}\n  Stored: {}\n",
            entry.artifact_id,
            entry.verdict,
            entry.total_score,
            entry.status,
            entry.original_path.display(),
            entry.quarantined_path.display()
        ));
    }

    output.trim_end().to_owned()
}

pub(crate) fn render_quarantine_list(entries: &[QuarantineEntry]) -> String {
    if entries.is_empty() {
        return String::from("Claw Quarantine\n===============\nEntries: 0");
    }

    let mut output = String::from("Claw Quarantine\n===============\n");
    output.push_str(&format!("Entries: {}\n", entries.len()));
    for entry in entries {
        output.push_str(&format!(
            "- {} [{} | score {} | status {}]\n  SHA-256: {}\n  Source: {}\n  Stored: {}\n",
            entry.artifact_id,
            entry.verdict,
            entry.total_score,
            entry.status,
            entry.sha256,
            entry.original_path.display(),
            entry.quarantined_path.display()
        ));
    }

    output.trim_end().to_owned()
}

pub(crate) fn render_restore_result(artifact_id: &str, restored_path: &Path) -> String {
    format!(
        "Claw Restore\n============\nArtifact: {artifact_id}\nRestored: {}",
        restored_path.display()
    )
}

pub(crate) fn render_export_result(result: &QuarantineExportResult) -> String {
    format!(
        "Claw Export\n===========\nArtifact: {}\nDirectory: {}\nFile: {}\nManifest: {}",
        result.artifact_id,
        result.export_directory.display(),
        result.artifact_path.display(),
        result.manifest_path.display()
    )
}

pub(crate) fn render_delete_result(entry: &QuarantineEntry) -> String {
    format!(
        "Claw Delete\n===========\nArtifact: {}\nStatus: {}\nRemoved: {}",
        entry.artifact_id,
        entry.status,
        entry.quarantined_path.display()
    )
}

pub(crate) fn render_rescan_result(
    artifact_id: &str,
    report: &ScanTargetReport,
    verbosity: ReportVerbosity,
) -> String {
    format!(
        "Claw Quarantine Rescan\n======================\nArtifact: {artifact_id}\n\n{}",
        terminal::render_terminal(report, verbosity)
    )
}
