// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{AppConfig, Finding, Path};
use crate::domain::{DetectionFamily, Evidence, FindingAttribution, FindingSemanticRole, Severity};

pub(super) trait ContainerAnalyzer {
    fn findings(
        &self,
        container_path: &Path,
        stats: &ArchiveAnalysisStats,
        config: &AppConfig,
    ) -> Vec<Finding>;
}

pub(super) struct ArchiveContainerAnalyzer;

impl ContainerAnalyzer for ArchiveContainerAnalyzer {
    fn findings(
        &self,
        container_path: &Path,
        stats: &ArchiveAnalysisStats,
        config: &AppConfig,
    ) -> Vec<Finding> {
        build_archive_findings(container_path, stats, config)
    }
}

pub(super) const ARCHIVE_CONTAINER_ANALYZER: ArchiveContainerAnalyzer = ArchiveContainerAnalyzer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SuspiciousArchiveEntryPathKind {
    EmptyPath,
    AbsolutePath,
    PathTraversal,
    DuplicatePath,
}

#[derive(Debug, Default)]
pub(super) struct ArchiveAnalysisStats {
    pub(super) entry_count: usize,
    pub(super) archive_size: u64,
    pub(super) declared_unpacked_bytes: u64,
    pub(super) encrypted_entry_count: usize,
    pub(super) nested_archive_count: usize,
    pub(super) suspicious_empty_path_count: usize,
    pub(super) suspicious_absolute_path_count: usize,
    pub(super) suspicious_path_traversal_count: usize,
    pub(super) suspicious_duplicate_path_count: usize,
    pub(super) unpacked_limit_hits: usize,
}

impl ArchiveAnalysisStats {
    pub(super) fn new(entry_count: usize, archive_size: u64) -> Self {
        Self {
            entry_count,
            archive_size,
            ..Self::default()
        }
    }

    pub(super) fn suspicious_entry_path_count(&self) -> usize {
        self.suspicious_empty_path_count
            + self.suspicious_absolute_path_count
            + self.suspicious_path_traversal_count
            + self.suspicious_duplicate_path_count
    }

    pub(super) fn record_suspicious_path(&mut self, kind: SuspiciousArchiveEntryPathKind) {
        match kind {
            SuspiciousArchiveEntryPathKind::EmptyPath => self.suspicious_empty_path_count += 1,
            SuspiciousArchiveEntryPathKind::AbsolutePath => {
                self.suspicious_absolute_path_count += 1;
            }
            SuspiciousArchiveEntryPathKind::PathTraversal => {
                self.suspicious_path_traversal_count += 1;
            }
            SuspiciousArchiveEntryPathKind::DuplicatePath => {
                self.suspicious_duplicate_path_count += 1;
            }
        }
    }

    pub(super) fn record_entry_skip_reason(&mut self, reason: &str) {
        if reason.contains("password-protected") {
            self.encrypted_entry_count += 1;
        }
    }
}

fn build_archive_findings(
    archive_path: &Path,
    stats: &ArchiveAnalysisStats,
    config: &AppConfig,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let max_archive_total_unpacked_bytes = config.scan.archive_total_unpacked_bytes();

    // These findings still depend on traversal-time aggregate stats, so they remain here
    // until we promote the corresponding counters into ArchiveMetadata as well.
    let expansion_ratio = if stats.archive_size == 0 {
        0
    } else {
        stats.declared_unpacked_bytes / stats.archive_size
    };

    if stats.unpacked_limit_hits > 0
        || stats.declared_unpacked_bytes > max_archive_total_unpacked_bytes
        || (stats.declared_unpacked_bytes >= 8 * 1024 * 1024 && expansion_ratio >= 8)
    {
        findings.push(
            Finding::new(
                "archive_oversized_content",
                "Archive declares oversized unpacked content",
                Severity::Medium,
                "archive.layout",
                format!(
                    "The archive declares {} bytes of unpacked content from a {}-byte container.",
                    stats.declared_unpacked_bytes, stats.archive_size
                ),
                0,
            )
            .with_semantic_role(FindingSemanticRole::AnalysisObstacle)
            .with_evidence(vec![
                Evidence::heuristic(
                    "The archive metadata indicates a large unpacked footprint relative to the container size",
                )
                .with_detail("archive_path", archive_path.display().to_string())
                .with_detail("archive_size", stats.archive_size.to_string())
                .with_detail(
                    "declared_unpacked_bytes",
                    stats.declared_unpacked_bytes.to_string(),
                )
                .with_detail("expansion_ratio", expansion_ratio.to_string())
                .with_detail("unpacked_limit_hits", stats.unpacked_limit_hits.to_string()),
            ]),
        );
    }

    if stats.nested_archive_count > 0 {
        findings.push(
            Finding::new(
                "archive_nested_archives",
                "Archive contains nested archives",
                Severity::Low,
                "archive.layout",
                format!(
                    "The archive contains {} nested archive payload(s).",
                    stats.nested_archive_count
                ),
                0,
            )
            .with_semantic_role(FindingSemanticRole::AnalysisObstacle)
            .with_evidence(vec![
                Evidence::heuristic(
                    "Observed one or more archive entries that are themselves archives",
                )
                .with_detail("archive_path", archive_path.display().to_string())
                .with_detail(
                    "nested_archive_count",
                    stats.nested_archive_count.to_string(),
                ),
            ]),
        );
    }

    if stats.suspicious_entry_path_count() > 0 {
        findings.push(
            Finding::new(
                "archive_suspicious_entry_paths",
                "Archive contains suspicious entry paths",
                Severity::Medium,
                "archive.layout",
                format!(
                    "The archive contains {} entry path(s) with suspicious naming or layout characteristics.",
                    stats.suspicious_entry_path_count()
                ),
                20,
            )
            .with_semantic_role(FindingSemanticRole::SecuritySignal)
            .with_evidence(vec![
                Evidence::heuristic(
                    "Observed archive entry paths that were empty, absolute, duplicated, or used traversal segments",
                )
                .with_detail("archive_path", archive_path.display().to_string())
                .with_detail(
                    "suspicious_entry_paths",
                    stats.suspicious_entry_path_count().to_string(),
                )
                .with_detail("empty_paths", stats.suspicious_empty_path_count.to_string())
                .with_detail(
                    "absolute_paths",
                    stats.suspicious_absolute_path_count.to_string(),
                )
                .with_detail(
                    "path_traversal_paths",
                    stats.suspicious_path_traversal_count.to_string(),
                )
                .with_detail(
                    "duplicate_paths",
                    stats.suspicious_duplicate_path_count.to_string(),
                ),
            ]),
        );
    }

    for finding in &mut findings {
        finding.attribution =
            FindingAttribution::heuristic_container(Some(DetectionFamily::Archive));
    }

    findings
}
