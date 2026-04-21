// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    ArtifactRequest, ScanResources, TargetScanOutput, scan_artifact_request,
    try_scan_archive_candidate,
};
use crate::{
    app::scan_service::{DirectoryScanProgress, DirectoryScanProgressPhase},
    domain::{BatchScanReport, ScanIssue, ScanReport, ScanTargetReport},
    error::{ClawError, Result},
    infra::filesystem,
};
use std::{fs, path::Path};
use tracing::{debug, info, warn};

pub(super) fn execute_scan_target<F>(
    path: &Path,
    recursive: bool,
    resources: ScanResources<'_>,
    progress: &mut F,
) -> Result<ScanTargetReport>
where
    F: FnMut(DirectoryScanProgress),
{
    progress(DirectoryScanProgress {
        target_path: path.to_path_buf(),
        recursive,
        phase: DirectoryScanProgressPhase::Started,
        processed_entries: 0,
        discovered_files: 0,
        scanned_files: 0,
        issues: 0,
        current_path: None,
    });
    info!(
        target = %path.display(),
        recursive,
        yara_enabled = resources.config.yara.enabled,
        has_iocs = resources.ioc_database.is_some(),
        "preparing scan target"
    );

    let metadata =
        fs::metadata(path).map_err(|source| filesystem::map_metadata_error(path, source))?;

    if metadata.is_file() {
        debug!(target = %path.display(), "scan target resolved as file");
        let candidate = filesystem::normalize_file_candidate(path)?;
        if let Some(batch_report) = try_scan_archive_candidate_as_batch(&candidate, resources)? {
            progress(DirectoryScanProgress {
                target_path: path.to_path_buf(),
                recursive,
                phase: DirectoryScanProgressPhase::Completed,
                processed_entries: batch_report.summary.processed_entries,
                discovered_files: batch_report.summary.total_files,
                scanned_files: batch_report.files.len(),
                issues: batch_report.issues.len(),
                current_path: None,
            });
            return Ok(ScanTargetReport::Directory(batch_report));
        }

        let report = scan_candidate(&candidate, resources).map(ScanTargetReport::SingleFile)?;
        progress(DirectoryScanProgress {
            target_path: path.to_path_buf(),
            recursive,
            phase: DirectoryScanProgressPhase::Completed,
            processed_entries: 1,
            discovered_files: 1,
            scanned_files: 1,
            issues: 0,
            current_path: Some(path.to_path_buf()),
        });
        return Ok(report);
    }

    if metadata.is_dir() {
        debug!(target = %path.display(), "scan target resolved as directory");
        return scan_directory_with_resources(path, recursive, resources, progress)
            .map(ScanTargetReport::Directory);
    }

    Err(ClawError::UnsupportedPath(path.to_path_buf()))
}

pub(super) fn execute_scan_file<F>(
    path: &Path,
    resources: ScanResources<'_>,
    progress: &mut F,
) -> Result<ScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    let candidate = filesystem::normalize_file_candidate(path)?;
    progress(DirectoryScanProgress {
        target_path: path.to_path_buf(),
        recursive: false,
        phase: DirectoryScanProgressPhase::Started,
        processed_entries: 0,
        discovered_files: 0,
        scanned_files: 0,
        issues: 0,
        current_path: None,
    });
    let report = scan_candidate(&candidate, resources)?;
    progress(DirectoryScanProgress {
        target_path: path.to_path_buf(),
        recursive: false,
        phase: DirectoryScanProgressPhase::Completed,
        processed_entries: 1,
        discovered_files: 1,
        scanned_files: 1,
        issues: 0,
        current_path: Some(path.to_path_buf()),
    });
    Ok(report)
}

pub(super) fn execute_scan_directory<F>(
    path: &Path,
    recursive: bool,
    resources: ScanResources<'_>,
    progress: &mut F,
) -> Result<BatchScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    scan_directory_with_resources(path, recursive, resources, progress)
}

fn scan_directory_with_resources<F>(
    path: &Path,
    recursive: bool,
    resources: ScanResources<'_>,
    progress: &mut F,
) -> Result<BatchScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    let (root_path, entries) = filesystem::walk_target_entries(path, recursive)?;
    info!(
        root = %root_path.display(),
        recursive,
        "starting directory scan"
    );
    let mut files = Vec::new();
    let mut findings = Vec::new();
    let mut issues = Vec::new();
    let mut discovered_files = 0usize;
    let mut processed_entries = 0usize;

    for entry in entries {
        processed_entries += 1;
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let error_path = error
                    .path()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| root_path.clone());
                issues.push(ScanIssue::error(error_path, error.to_string()));
                continue;
            }
        };

        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }

        discovered_files += 1;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                issues.push(ScanIssue::error(entry.path(), error.to_string()));
                continue;
            }
        };
        let candidate = filesystem::ScanCandidate {
            path: entry.into_path(),
            metadata,
        };

        match scan_candidate_target(&candidate, resources) {
            Ok(output) => {
                files.extend(output.files);
                findings.extend(output.findings);
                issues.extend(output.issues);
            }
            Err(error) => {
                let issue = scan_issue_for_error(&candidate.path, error);
                match issue.kind {
                    crate::domain::ScanIssueKind::Error => {
                        warn!(path = %issue.path.display(), message = %issue.message, "failed to scan file");
                    }
                    crate::domain::ScanIssueKind::Skipped => {
                        info!(path = %issue.path.display(), message = %issue.message, "skipped file during scan");
                    }
                }
                issues.push(issue);
            }
        }
        progress(DirectoryScanProgress {
            target_path: root_path.clone(),
            recursive,
            phase: DirectoryScanProgressPhase::Running,
            processed_entries,
            discovered_files,
            scanned_files: files.len(),
            issues: issues.len(),
            current_path: Some(candidate.path.clone()),
        });
    }

    info!(
        root = %root_path.display(),
        discovered_files,
        scanned_files = files.len(),
        issues = issues.len(),
        "completed directory scan"
    );
    progress(DirectoryScanProgress {
        target_path: root_path.clone(),
        recursive,
        phase: DirectoryScanProgressPhase::Completed,
        processed_entries,
        discovered_files,
        scanned_files: files.len(),
        issues: issues.len(),
        current_path: None,
    });

    Ok(BatchScanReport::from_parts_with_findings(
        root_path, recursive, files, findings, issues,
    ))
}

fn scan_candidate(
    candidate: &filesystem::ScanCandidate,
    resources: ScanResources<'_>,
) -> Result<ScanReport> {
    scan_artifact_request(&ArtifactRequest::filesystem_candidate(candidate), resources)
}

fn scan_candidate_target(
    candidate: &filesystem::ScanCandidate,
    resources: ScanResources<'_>,
) -> Result<TargetScanOutput> {
    if let Some(output) = try_scan_archive_candidate(candidate, resources)? {
        return Ok(output);
    }

    scan_candidate(candidate, resources).map(TargetScanOutput::single)
}

fn try_scan_archive_candidate_as_batch(
    candidate: &filesystem::ScanCandidate,
    resources: ScanResources<'_>,
) -> Result<Option<BatchScanReport>> {
    let Some(output) = try_scan_archive_candidate(candidate, resources)? else {
        return Ok(None);
    };

    Ok(Some(BatchScanReport::from_parts_with_findings(
        candidate.path.clone(),
        false,
        output.files,
        output.findings,
        output.issues,
    )))
}

fn scan_issue_for_error(path: &Path, error: ClawError) -> ScanIssue {
    let message = error.to_string();
    if error.is_skippable() {
        return ScanIssue::skipped(path, message);
    }

    ScanIssue::error(path, message)
}
