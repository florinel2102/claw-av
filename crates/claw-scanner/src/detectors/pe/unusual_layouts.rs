// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct UnusualPeSectionLayoutsDetector;

impl Detector for UnusualPeSectionLayoutsDetector {
    fn id(&self) -> &'static str {
        "pe.unusual_layouts"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };
        if metadata.sections.len() < 2 {
            return Ok(Vec::new());
        }

        let mut issues = Vec::new();

        for pair in metadata.sections.windows(2) {
            let left = &pair[0];
            let right = &pair[1];

            if right.raw_offset < left.raw_offset {
                issues.push(format!(
                    "{} raw offset 0x{:08x} comes before {} raw offset 0x{:08x}",
                    right.name, right.raw_offset, left.name, left.raw_offset
                ));
            }

            if right.virtual_address < left.virtual_address {
                issues.push(format!(
                    "{} virtual address 0x{:08x} comes before {} virtual address 0x{:08x}",
                    right.name, right.virtual_address, left.name, left.virtual_address
                ));
            }
        }

        if issues.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "pe_unusual_section_layouts",
                "Unusual PE section layouts",
                Severity::Low,
                self.id(),
                format!(
                    "Detected unusual section ordering inside the PE image: {}. Non-standard layout can indicate manual modification, obfuscation, or packer behavior.",
                    issues.join("; ")
                ),
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic("Section ordering is not monotonic in file or virtual layout")
                    .with_detail("issues", issues.join("; "))
                    .with_detail("section_count", metadata.sections.len().to_string()),
            ]),
        ])
    }
}
