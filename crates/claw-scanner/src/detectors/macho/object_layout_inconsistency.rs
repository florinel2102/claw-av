// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct InconsistentMachoObjectLayoutDetector;

impl Detector for InconsistentMachoObjectLayoutDetector {
    fn id(&self) -> &'static str {
        "macho.object_layout_inconsistency"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        let inconsistent_slices: Vec<String> = metadata
            .slices
            .iter()
            .filter_map(|slice| {
                let issues = slice.object_layout_issues();
                if issues.is_empty() {
                    return None;
                }

                Some(format!("{} {}", slice.architecture, issues.join("; ")))
            })
            .collect();

        if inconsistent_slices.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "macho_object_layout_inconsistency",
                "Suspicious Mach-O object layout",
                Severity::Medium,
                self.id(),
                format!(
                    "Detected Mach-O object layout inconsistencies: {}.",
                    inconsistent_slices.join("; ")
                ),
                25,
            )
            .with_evidence(vec![
                Evidence::heuristic(
                    "The Mach-O object layout contains executable-style signals or other contradictions",
                )
                .with_detail("issues", inconsistent_slices.join("; "))
                .with_detail("slice_count", metadata.slices.len().to_string()),
            ]),
        ])
    }
}
