// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{
        DetectionFamily, Evidence, Finding, FindingAttribution, FindingSemanticRole, Severity,
    },
};

pub(crate) struct ArchiveHighEntryCountDetector;

impl Detector for ArchiveHighEntryCountDetector {
    fn id(&self) -> &'static str {
        "archive.high_entry_count"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic_container(Some(DetectionFamily::Archive))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(archive_metadata) = context.archive_metadata else {
            return Ok(Vec::new());
        };

        if archive_metadata.entry_count < 64 {
            return Ok(Vec::new());
        }

        let scan_limit = context.config.scan.archive_entry_limit;

        Ok(vec![Finding::new(
            "archive_high_entry_count",
            "Archive contains many entries",
            Severity::Low,
            self.id(),
            format!(
                "The archive contains {} entries, which is unusually dense for a single container.",
                archive_metadata.entry_count
            ),
            0,
        )
        .with_semantic_role(FindingSemanticRole::AnalysisObstacle)
        .with_evidence(vec![Evidence::heuristic(
            "Observed an archive entry count that exceeded the normal inspection threshold",
        )
        .with_detail("archive_path", context.file.path.display().to_string())
        .with_detail("entry_count", archive_metadata.entry_count.to_string())
        .with_detail("scan_limit", scan_limit.to_string())])])
    }
}
