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

pub(crate) struct ElfParseSourceDetector;

impl Detector for ElfParseSourceDetector {
    fn id(&self) -> &'static str {
        "elf.parse_source"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };

        let strategy = metadata.source.parse_source_strategy();
        let policy = ParseSourcePolicy {
            tolerant: ParseSourceFindingInfo {
                id: "elf_tolerant_parse_source",
                title: "ELF required tolerant parsing",
                severity: Severity::Low,
                reason: "The strict ELF parser could not fully interpret this file, so basic metadata was recovered with tolerant parsing. This is common in truncated, malformed, or evasive ELF binaries.",
            },
            mixed: None,
        };

        let finding = build_parse_source_finding(
            self.id(),
            strategy,
            policy,
            "Recorded which ELF parsing path produced the metadata",
            "elf_source",
            metadata.source.label(),
            &[
                ("segment_count", metadata.segments.len().to_string()),
                ("section_count", metadata.section_count.to_string()),
                (
                    "has_section_headers",
                    metadata.has_section_headers.to_string(),
                ),
            ],
        );

        Ok(finding.into_iter().collect())
    }
}
