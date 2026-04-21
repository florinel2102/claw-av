// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::container::{ARCHIVE_CONTAINER_ANALYZER, ArchiveAnalysisStats, ContainerAnalyzer};
use super::{
    ArtifactRequest, Path, ScanIssue, ScanResources, TargetScanOutput,
    scan_archive_container_findings,
};
use crate::{app::config::AppConfig, error::Result};
use tracing::debug;

pub(super) fn initialize_archive_scan(
    request: &ArtifactRequest<'_>,
    archive_path: &Path,
    entry_count: usize,
    archive_size: u64,
    resources: ScanResources<'_>,
) -> Result<(TargetScanOutput, ArchiveAnalysisStats)> {
    let mut output = TargetScanOutput::default();
    let archive_stats = ArchiveAnalysisStats::new(entry_count, archive_size);

    // Container findings backed only by archive metadata now flow through the normal
    // detector pipeline, just like PE/ELF/script findings do for payload artifacts.
    output
        .findings
        .extend(scan_archive_container_findings(request, resources)?);

    // The filesystem and in-memory archive paths share the same bootstrap stage before
    // entry traversal decides whether we recurse, skip, or scan payload artifacts.
    debug!(
        path = %archive_path.display(),
        entry_count,
        archive_size,
        "initialized archive scan state"
    );

    Ok((output, archive_stats))
}

pub(super) fn maybe_skip_for_entry_limit(
    output: &mut TargetScanOutput,
    archive_path: &Path,
    archive_stats: &ArchiveAnalysisStats,
    config: &AppConfig,
) -> bool {
    if archive_stats.entry_count <= config.scan.archive_entry_limit {
        return false;
    }

    finalize_archive_scan(output, archive_path, archive_stats, config);
    output.issues.push(ScanIssue::skipped(
        archive_path,
        format!(
            "archive contains {} entries and exceeds the scan limit ({})",
            archive_stats.entry_count, config.scan.archive_entry_limit
        ),
    ));

    true
}

pub(super) fn finalize_archive_scan(
    output: &mut TargetScanOutput,
    archive_path: &Path,
    archive_stats: &ArchiveAnalysisStats,
    config: &AppConfig,
) {
    output.findings.extend(ARCHIVE_CONTAINER_ANALYZER.findings(
        archive_path,
        archive_stats,
        config,
    ));
}
