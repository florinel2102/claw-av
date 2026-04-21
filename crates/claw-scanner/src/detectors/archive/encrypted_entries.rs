// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{
        DetectionFamily, Evidence, Finding, FindingAttribution, FindingSemanticRole, Severity,
    },
};

pub(crate) struct ArchiveEncryptedEntriesDetector;

impl Detector for ArchiveEncryptedEntriesDetector {
    fn id(&self) -> &'static str {
        "archive.encrypted_entries"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic_container(Some(DetectionFamily::Archive))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(archive_metadata) = context.archive_metadata else {
            return Ok(Vec::new());
        };

        if archive_metadata.encrypted_entry_count == 0 {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "archive_encrypted_entries",
                "Archive contains encrypted entries",
                Severity::Low,
                self.id(),
                format!(
                    "The archive contains {} password-protected entry/entries that could not be inspected.",
                    archive_metadata.encrypted_entry_count
                ),
                0,
            )
            .with_semantic_role(FindingSemanticRole::CoverageNote)
            .with_evidence(vec![
                Evidence::heuristic(
                    "One or more archive entries required a password and could not be scanned",
                )
                .with_detail("archive_path", context.file.path.display().to_string())
                .with_detail(
                    "encrypted_entry_count",
                    archive_metadata.encrypted_entry_count.to_string(),
                ),
            ]),
        ])
    }
}
