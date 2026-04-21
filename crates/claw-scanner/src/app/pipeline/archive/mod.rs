// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod bootstrap;
mod container;
mod entries;
mod types;

use super::{
    ArtifactRequest, ScanResources, allowlisted_report_for_request, build_allowlisted_report,
    enforce_file_size_limit, identify_artifact, prepare_artifact, run_heuristics_stage,
    scan_artifact_request,
};
use crate::{
    app::config::AppConfig,
    domain::{Finding, ScanIssue},
    error::{ClawError, Result},
    infra::{archive, filesystem},
};
use bootstrap::{finalize_archive_scan, initialize_archive_scan, maybe_skip_for_entry_limit};
use entries::{EntryTraversalState, process_archive_entry, process_archive_entry_view};
use std::path::Path;
use tracing::{debug, info};
pub(crate) use types::TargetScanOutput;

pub(crate) fn try_scan_candidate(
    candidate: &filesystem::ScanCandidate,
    resources: ScanResources<'_>,
) -> Result<Option<TargetScanOutput>> {
    let Some(archive_kind) = archive::detect_kind_from_path(&candidate.path) else {
        return Ok(None);
    };

    let request = ArtifactRequest::filesystem_candidate(candidate);
    if resources.config.policy.is_path_allowlisted(&candidate.path) {
        info!(
            path = %candidate.path.display(),
            "skipping archive expansion for allowlisted path"
        );
        return Ok(Some(TargetScanOutput::single(
            allowlisted_report_for_request(&request, resources.config)?,
        )));
    }

    enforce_file_size_limit(&candidate.path, candidate.metadata.len(), resources.config)?;
    let identity = identify_artifact(&request)?;

    if resources
        .config
        .policy
        .is_hash_allowlisted(&identity.sha256)
    {
        info!(
            path = %candidate.path.display(),
            sha256 = %identity.sha256,
            "skipping archive expansion for allowlisted hash"
        );

        return Ok(Some(TargetScanOutput::single(build_allowlisted_report(
            identity.file,
            identity.sha256,
            &resources.config.scoring,
            &resources.config.decision.engine_weights,
            resources.config.decision.use_weighted_as_primary,
        ))));
    }

    debug!(
        path = %candidate.path.display(),
        archive_kind = archive_kind.label(),
        archive_size = candidate.metadata.len(),
        "scanning archive target"
    );

    scan_archive_path(
        candidate,
        archive_kind,
        0,
        candidate.metadata.len(),
        resources,
    )
    .map(Some)
}

pub(super) fn scan_archive_bytes(
    archive_path: &Path,
    archive_bytes: &[u8],
    archive_depth: usize,
    resources: ScanResources<'_>,
) -> Result<TargetScanOutput> {
    let archive_kind = archive::detect_kind(archive_path, archive_bytes)
        .ok_or_else(|| ClawError::UnsupportedPath(archive_path.to_path_buf()))?;

    let entries = archive::parse_entries(archive_kind, archive_path, archive_bytes)?;

    scan_archive_entries(
        archive_path,
        archive_bytes,
        entries,
        archive_depth,
        archive_bytes.len() as u64,
        resources,
    )
}

fn scan_archive_entries(
    archive_path: &Path,
    archive_bytes: &[u8],
    entries: Vec<archive::ArchiveEntry>,
    archive_depth: usize,
    archive_size: u64,
    resources: ScanResources<'_>,
) -> Result<TargetScanOutput> {
    let (mut output, mut archive_stats) = initialize_archive_scan(
        &ArtifactRequest::virtual_file(archive_path, archive_bytes),
        archive_path,
        entries.len(),
        archive_size,
        resources,
    )?;
    if maybe_skip_for_entry_limit(&mut output, archive_path, &archive_stats, resources.config) {
        return Ok(output);
    }

    let mut traversal =
        EntryTraversalState::new(resources.config.scan.archive_total_unpacked_bytes());

    for entry in entries {
        process_archive_entry(
            archive_path,
            entry,
            archive_depth,
            &mut traversal,
            &mut output,
            &mut archive_stats,
            resources,
        );
    }

    finalize_archive_scan(&mut output, archive_path, &archive_stats, resources.config);

    Ok(output)
}

fn scan_archive_path(
    candidate: &filesystem::ScanCandidate,
    archive_kind: archive::ArchiveKind,
    archive_depth: usize,
    archive_size: u64,
    resources: ScanResources<'_>,
) -> Result<TargetScanOutput> {
    let archive_path = &candidate.path;
    let entry_count = archive::entry_count_from_path(archive_kind, archive_path)?;

    let (mut output, mut archive_stats) = initialize_archive_scan(
        &ArtifactRequest::filesystem_candidate(candidate),
        archive_path,
        entry_count,
        archive_size,
        resources,
    )?;
    if maybe_skip_for_entry_limit(&mut output, archive_path, &archive_stats, resources.config) {
        return Ok(output);
    }

    let mut traversal =
        EntryTraversalState::new(resources.config.scan.archive_total_unpacked_bytes());

    archive::visit_entries_from_path(archive_kind, archive_path, |entry| {
        process_archive_entry_view(
            archive_path,
            entry,
            archive_depth,
            &mut traversal,
            &mut output,
            &mut archive_stats,
            resources,
        );
    })?;

    finalize_archive_scan(&mut output, archive_path, &archive_stats, resources.config);

    Ok(output)
}

pub(super) fn scan_issue_for_error(path: &Path, error: ClawError) -> ScanIssue {
    let message = error.to_string();
    if error.is_skippable() {
        return ScanIssue::skipped(path, message);
    }

    ScanIssue::error(path, message)
}

pub(super) fn scan_archive_container_findings(
    request: &ArtifactRequest<'_>,
    resources: ScanResources<'_>,
) -> Result<Vec<Finding>> {
    // Re-enter the standard artifact pipeline so archive-specific heuristics are selected
    // by AnalysisTargetKind::Archive instead of being hard-coded in this stage.

    let identity = identify_artifact(request)?;
    let artifact = prepare_artifact(request, identity)?;

    run_heuristics_stage(&artifact, resources)
}
