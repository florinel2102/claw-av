// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct MalformedPeHeadersDetector;

impl Detector for MalformedPeHeadersDetector {
    fn id(&self) -> &'static str {
        "pe.malformed_headers"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let mut issues = Vec::new();

        if metadata.sections.is_empty() {
            issues.push(String::from("header declares no sections"));
        }

        if !entry_point_in_section(metadata.entry_point, &metadata.sections) {
            issues.push(format!(
                "entry point 0x{:08x} is outside all declared sections",
                metadata.entry_point
            ));
        }

        for section in &metadata.sections {
            if section.name.trim().is_empty() {
                issues.push(String::from("a section has an empty name"));
            }

            if section.raw_size > 0 && section.virtual_size == 0 {
                issues.push(format!(
                    "section {} has raw data but zero virtual size",
                    section.name
                ));
            }
        }

        if has_overlapping_virtual_sections(&metadata.sections) {
            issues.push(String::from(
                "declared sections overlap in virtual address space",
            ));
        }

        if issues.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "pe_malformed_headers",
                "Malformed PE headers",
                Severity::High,
                self.id(),
                format!(
                    "Detected inconsistent PE header data: {}.",
                    issues.join("; ")
                ),
                40,
            )
            .with_evidence(vec![
                Evidence::heuristic(
                    "PE header consistency checks reported one or more structural issues",
                )
                .with_detail("issues", issues.join("; ")),
            ]),
        ])
    }
}

fn entry_point_in_section(entry_point: u32, sections: &[crate::domain::PeSection]) -> bool {
    sections.iter().any(|section| {
        let span = section.virtual_size.max(section.raw_size).max(1);
        let start = section.virtual_address;
        let Some(end) = start.checked_add(span) else {
            return false;
        };

        (start..end).contains(&entry_point)
    })
}

fn has_overlapping_virtual_sections(sections: &[crate::domain::PeSection]) -> bool {
    for (index, left) in sections.iter().enumerate() {
        let left_span = left.virtual_size.max(left.raw_size).max(1);
        let Some(left_end) = left.virtual_address.checked_add(left_span) else {
            return true;
        };

        for right in &sections[index + 1..] {
            let right_span = right.virtual_size.max(right.raw_size).max(1);
            let Some(right_end) = right.virtual_address.checked_add(right_span) else {
                return true;
            };

            if left.virtual_address < right_end && right.virtual_address < left_end {
                return true;
            }
        }
    }

    false
}
