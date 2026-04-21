// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod archive;
mod artifact;
mod heuristics_stage;
pub(crate) mod job;
mod prepare;
mod report;
mod resources;
mod runtime;
mod sandbox_findings;
mod sandbox_stage;
mod target;
mod yara_stage;

use crate::{
    Result, app::config::AppConfig, detectors::DetectionContext, domain::ScanDecision,
    domain::ScanReport, error::ClawError,
};
use std::path::Path;
use tracing::{debug, info, warn};

pub(crate) use archive::{TargetScanOutput, try_scan_candidate as try_scan_archive_candidate};
pub(crate) use artifact::{ArtifactRequest, PreparedArtifact};
pub(crate) use heuristics_stage::run as run_heuristics_stage;
#[allow(unused_imports)]
pub(crate) use job::{
    scan_directory, scan_directory_with_progress, scan_file, scan_file_with_progress,
    scan_request_with_progress, scan_target, scan_target_with_progress,
};
pub(crate) use prepare::{identify_artifact, prepare_artifact};
pub(crate) use report::build_allowlisted_report;
pub(crate) use report::build_report;
pub(crate) use resources::ScanResources;
pub(crate) use runtime::ScannerRuntime;
pub(crate) use sandbox_findings::derive_dynamic_findings;
pub(crate) use sandbox_stage::run as run_sandbox_stage;
pub(crate) use yara_stage::run as run_yara_stage;

fn detection_context<'a>(
    artifact: &'a PreparedArtifact,
    resources: ScanResources<'a>,
) -> DetectionContext<'a> {
    DetectionContext {
        config: resources.config,
        file: &artifact.file,
        file_bytes: artifact.bytes.as_deref(),
        sha256: &artifact.sha256,
        analysis_target: artifact.analysis_target,
        archive_metadata: artifact.archive_metadata.as_ref(),
        ioc_database: resources.ioc_database,
        elf_metadata: artifact.elf_metadata.as_ref(),
        macho_metadata: artifact.macho_metadata.as_ref(),
        pe_metadata: artifact.pe_metadata.as_ref(),
        script_kind: artifact.script_kind,
        script_text: artifact.script_text.as_deref(),
        yara_engine: resources.yara_engine,
    }
}

pub(crate) fn scan_artifact_request(
    request: &ArtifactRequest<'_>,
    resources: ScanResources<'_>,
) -> Result<ScanReport> {
    debug!(
        path = %request.file.path.display(),
        size = request.file.size,
        source = ?request.source,
        "scanning artifact request"
    );

    if resources
        .config
        .policy
        .is_path_allowlisted(&request.file.path)
    {
        info!(
            path = %request.file.path.display(),
            "skipping detections for allowlisted path"
        );
        return allowlisted_report_for_request(request, resources.config);
    }

    enforce_file_size_limit(&request.file.path, request.file.size, resources.config)?;

    let identity = identify_artifact(request)?;
    if resources
        .config
        .policy
        .is_hash_allowlisted(&identity.sha256)
    {
        info!(
            path = %request.file.path.display(),
            sha256 = %identity.sha256,
            "skipping detections for allowlisted hash"
        );
        return Ok(build_allowlisted_report(
            identity.file,
            identity.sha256,
            &resources.config.scoring,
            &resources.config.decision.engine_weights,
            resources.config.decision.use_weighted_as_primary,
        ));
    }

    let artifact = prepare_artifact(request, identity)?;
    let mut findings = run_yara_stage(&artifact, resources)?;
    findings.extend(run_heuristics_stage(&artifact, resources)?);
    let decision = ScanDecision::from_findings(&findings, &resources.config.scoring);
    let sandbox_trace = run_sandbox_stage(&artifact, &findings, decision.verdict, resources)?;
    if let Some(trace) = sandbox_trace.as_ref() {
        findings.extend(derive_dynamic_findings(
            trace,
            resources.config.sandbox.decision.max_score_delta,
        ));
    }
    debug!(
        path = %artifact.file.path.display(),
        source = ?artifact.source,
        findings = findings.len(),
        "completed artifact scan pipeline"
    );

    Ok(build_report(
        artifact,
        findings,
        sandbox_trace,
        &resources.config.scoring,
        &resources.config.decision.engine_weights,
        resources.config.decision.use_weighted_as_primary,
    ))
}

pub(crate) fn allowlisted_report_for_request(
    request: &ArtifactRequest<'_>,
    config: &AppConfig,
) -> Result<ScanReport> {
    let identity = identify_artifact(request)?;
    Ok(build_allowlisted_report(
        identity.file,
        identity.sha256,
        &config.scoring,
        &config.decision.engine_weights,
        config.decision.use_weighted_as_primary,
    ))
}

pub(super) fn enforce_file_size_limit(
    path: &Path,
    file_size: u64,
    config: &AppConfig,
) -> Result<()> {
    let Some(max_file_size_mb) = config.scan.max_file_size_mb else {
        return Ok(());
    };
    let max_file_size = config
        .scan
        .max_file_size_bytes()
        .expect("configured megabyte limit should convert to bytes");

    if file_size > max_file_size {
        warn!(
            path = %path.display(),
            file_size,
            max_file_size_mb,
            max_file_size,
            "file exceeds configured size limit"
        );
        return Err(ClawError::FileTooLarge {
            path: path.to_path_buf(),
            size: file_size,
            max_size_mb: max_file_size_mb,
        });
    }

    Ok(())
}
