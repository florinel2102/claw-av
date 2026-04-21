// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::container::{ArchiveAnalysisStats, SuspiciousArchiveEntryPathKind};
use super::{
    ArtifactRequest, Path, ScanIssue, ScanResources, TargetScanOutput, archive, scan_archive_bytes,
    scan_artifact_request, scan_issue_for_error,
};
use std::collections::HashSet;

#[derive(Debug, Default)]
pub(super) struct EntryTraversalState {
    seen_entry_paths: HashSet<String>,
    total_unpacked_bytes: u64,
    max_archive_total_unpacked_bytes: u64,
}

impl EntryTraversalState {
    pub(super) fn new(max_archive_total_unpacked_bytes: u64) -> Self {
        Self {
            max_archive_total_unpacked_bytes,
            ..Self::default()
        }
    }
}

pub(super) fn process_archive_entry_view(
    archive_path: &Path,
    entry: archive::ArchiveEntryView<'_>,
    archive_depth: usize,
    traversal: &mut EntryTraversalState,
    output: &mut TargetScanOutput,
    archive_stats: &mut ArchiveAnalysisStats,
    resources: ScanResources<'_>,
) {
    process_archive_entry_parts(
        archive_path,
        entry.name,
        entry.uncompressed_size,
        entry.bytes,
        entry.skip_reason,
        archive_depth,
        traversal,
        output,
        archive_stats,
        resources,
    );
}

pub(super) fn process_archive_entry(
    archive_path: &Path,
    entry: archive::ArchiveEntry,
    archive_depth: usize,
    traversal: &mut EntryTraversalState,
    output: &mut TargetScanOutput,
    archive_stats: &mut ArchiveAnalysisStats,
    resources: ScanResources<'_>,
) {
    process_archive_entry_parts(
        archive_path,
        &entry.name,
        entry.uncompressed_size,
        entry.bytes.as_deref(),
        entry.skip_reason.as_deref(),
        archive_depth,
        traversal,
        output,
        archive_stats,
        resources,
    );
}

#[allow(clippy::too_many_arguments)]
fn process_archive_entry_parts(
    archive_path: &Path,
    entry_name: &str,
    uncompressed_size: u64,
    entry_bytes: Option<&[u8]>,
    skip_reason: Option<&str>,
    archive_depth: usize,
    traversal: &mut EntryTraversalState,
    output: &mut TargetScanOutput,
    archive_stats: &mut ArchiveAnalysisStats,
    resources: ScanResources<'_>,
) {
    let nested_path = archive::nested_path(archive_path, entry_name);

    if let Some((skip_reason, reason_kind)) =
        suspicious_archive_entry_reason(entry_name, &mut traversal.seen_entry_paths)
    {
        archive_stats.record_suspicious_path(reason_kind);
        output
            .issues
            .push(ScanIssue::skipped(nested_path, skip_reason));
        return;
    }

    if let Some(skip_reason) = skip_reason {
        archive_stats.record_entry_skip_reason(skip_reason);
        output
            .issues
            .push(ScanIssue::skipped(nested_path, skip_reason));
        return;
    }

    let Some(entry_bytes) = entry_bytes else {
        return;
    };

    let entry_size = uncompressed_size.max(entry_bytes.len() as u64);
    archive_stats.declared_unpacked_bytes = archive_stats
        .declared_unpacked_bytes
        .saturating_add(entry_size);

    // Nested archives stay in the archive pipeline because they need recursive expansion,
    // not just a detector pass over already prepared bytes.
    let is_nested_archive = archive::detect_kind(&nested_path, entry_bytes).is_some();
    if is_nested_archive {
        archive_stats.nested_archive_count += 1;
    }

    if traversal.total_unpacked_bytes.saturating_add(entry_size)
        > traversal.max_archive_total_unpacked_bytes
    {
        archive_stats.unpacked_limit_hits += 1;
        output.issues.push(ScanIssue::skipped(
            nested_path,
            format!(
                "archive unpacked size limit exceeded (>{} bytes)",
                traversal.max_archive_total_unpacked_bytes
            ),
        ));
        return;
    }

    traversal.total_unpacked_bytes = traversal.total_unpacked_bytes.saturating_add(entry_size);

    if is_nested_archive {
        if archive_depth >= resources.config.scan.archive_recursion_depth {
            output.issues.push(ScanIssue::skipped(
                nested_path,
                format!(
                    "archive recursion depth limit reached ({})",
                    resources.config.scan.archive_recursion_depth
                ),
            ));
            return;
        }

        match scan_archive_bytes(&nested_path, entry_bytes, archive_depth + 1, resources) {
            Ok(nested_output) => {
                output.files.extend(nested_output.files);
                output.findings.extend(nested_output.findings);
                output.issues.extend(nested_output.issues);
            }
            Err(error) => output
                .issues
                .push(scan_issue_for_error(&nested_path, error)),
        }
        return;
    }

    let request = ArtifactRequest::virtual_file(&nested_path, entry_bytes);
    match scan_artifact_request(&request, resources) {
        Ok(report) => output.files.push(report),
        Err(error) => output
            .issues
            .push(scan_issue_for_error(&nested_path, error)),
    }
}

fn suspicious_archive_entry_reason(
    entry_name: &str,
    seen_entry_paths: &mut HashSet<String>,
) -> Option<(String, SuspiciousArchiveEntryPathKind)> {
    let normalized_name = entry_name.replace('\\', "/");
    let deduplicated_name = normalized_name.trim_start_matches('/');
    if deduplicated_name.is_empty() {
        return Some((
            String::from("archive entry has an empty path and was skipped"),
            SuspiciousArchiveEntryPathKind::EmptyPath,
        ));
    }

    if normalized_name.starts_with('/') || has_windows_drive_prefix(&normalized_name) {
        return Some((
            String::from("archive entry uses an absolute path and was skipped"),
            SuspiciousArchiveEntryPathKind::AbsolutePath,
        ));
    }

    if deduplicated_name.split('/').any(|segment| segment == "..") {
        return Some((
            String::from("archive entry uses path traversal segments and was skipped"),
            SuspiciousArchiveEntryPathKind::PathTraversal,
        ));
    }

    if !seen_entry_paths.insert(deduplicated_name.to_owned()) {
        return Some((
            String::from("archive entry path is duplicated and was skipped"),
            SuspiciousArchiveEntryPathKind::DuplicatePath,
        ));
    }

    None
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}
