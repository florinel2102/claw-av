// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{
        DetectionContext, Detector,
        parse_source::{ParseSourceFindingInfo, ParseSourcePolicy, build_parse_source_finding},
    },
    domain::{DetectionFamily, Finding, FindingAttribution, ParseSourceTagged, Severity},
};

pub(crate) struct MachoParseSourceDetector;

impl Detector for MachoParseSourceDetector {
    fn id(&self) -> &'static str {
        "macho.parse_source"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        let strategy = metadata.source.parse_source_strategy();
        let policy = ParseSourcePolicy {
            tolerant: ParseSourceFindingInfo {
                id: "macho_tolerant_parse_source",
                title: "Mach-O required tolerant parsing",
                severity: Severity::Low,
                reason: "The strict Mach-O parser could not fully interpret this file, so basic metadata was recovered with tolerant parsing. This is common in truncated, malformed, or evasive Mach-O binaries.",
            },
            mixed: None,
        };

        let finding = build_parse_source_finding(
            self.id(),
            strategy,
            policy,
            "Recorded which Mach-O parsing path produced the metadata",
            "macho_source",
            metadata.source.label(),
            &[
                ("is_universal", metadata.is_universal.to_string()),
                ("slice_count", metadata.slices.len().to_string()),
            ],
        );

        Ok(finding.into_iter().collect())
    }
}
