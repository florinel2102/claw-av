// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, ElfSource, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct MissingElfSectionHeadersDetector;

impl Detector for MissingElfSectionHeadersDetector {
    fn id(&self) -> &'static str {
        "elf.missing_section_headers"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };

        if metadata.source != ElfSource::Strict || metadata.has_section_headers {
            return Ok(Vec::new());
        }
        if !matches!(metadata.file_type.as_str(), "executable" | "shared_object") {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "elf_missing_section_headers",
                "ELF missing section headers",
                Severity::Low,
                self.id(),
                "The ELF file has loadable segments but no section header table. Sectionless binaries are often stripped, packed, or intentionally minimized to reduce analyst visibility.",
                15,
            )
            .with_evidence(vec![
                Evidence::heuristic("The ELF metadata is missing a section header table despite successful strict parsing")
                    .with_detail("elf_source", metadata.source.label())
                    .with_detail("file_type", &metadata.file_type)
                    .with_detail("has_section_headers", metadata.has_section_headers.to_string())
                    .with_detail("segment_count", metadata.segments.len().to_string()),
            ]),
        ])
    }
}
