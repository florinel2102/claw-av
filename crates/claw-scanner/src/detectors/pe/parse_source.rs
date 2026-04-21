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

pub(crate) struct PeParseSourceDetector;

impl Detector for PeParseSourceDetector {
    fn id(&self) -> &'static str {
        "pe.parse_source"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let strategy = metadata.source.parse_source_strategy();
        let policy = ParseSourcePolicy {
            tolerant: ParseSourceFindingInfo {
                id: "pe_tolerant_parse_source",
                title: "PE required tolerant parsing",
                severity: Severity::Low,
                reason: "The strict PE parser could not fully interpret this file, so metadata was recovered with tolerant parsing. This is common in malformed, hand-crafted, or evasive binaries.",
            },
            mixed: Some(ParseSourceFindingInfo {
                id: "pe_mixed_parse_source",
                title: "PE parsed with mixed strategy",
                severity: Severity::Info,
                reason: "Parsed core PE structure with the strict parser and enriched imports, resources, or version metadata with tolerant extraction.",
            }),
        };

        let finding = build_parse_source_finding(
            self.id(),
            strategy,
            policy,
            "Recorded which PE parsing path produced the metadata",
            "pe_source",
            metadata.source.label(),
            &[
                ("section_count", metadata.sections.len().to_string()),
                ("import_count", metadata.imports.len().to_string()),
                ("resource_count", metadata.resources.len().to_string()),
            ],
        );

        Ok(finding.into_iter().collect())
    }
}
