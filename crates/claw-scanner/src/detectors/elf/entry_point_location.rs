// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct SuspiciousElfEntryPointLocationDetector;

impl Detector for SuspiciousElfEntryPointLocationDetector {
    fn id(&self) -> &'static str {
        "elf.entry_point_location"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };

        if metadata.segments.is_empty() {
            return Ok(Vec::new());
        }

        let entry_segment = metadata
            .segments
            .iter()
            .find(|segment| {
                segment.segment_type == "LOAD"
                    && segment.contains_virtual_address(metadata.entry_point)
            })
            .or_else(|| {
                metadata
                    .segments
                    .iter()
                    .find(|segment| segment.contains_virtual_address(metadata.entry_point))
            });

        let Some(segment) = entry_segment else {
            return Ok(vec![
                Finding::new(
                    "elf_suspicious_entry_point_location",
                    "Suspicious ELF entry point location",
                    Severity::Medium,
                    self.id(),
                    format!(
                        "Entry point 0x{:x} does not resolve to any parsed program segment, which is unusual for a loadable ELF image.",
                        metadata.entry_point
                    ),
                    25,
                )
                .with_evidence(vec![
                    Evidence::heuristic("The ELF entry point does not map to any parsed program segment")
                        .with_detail("entry_point", format!("0x{:x}", metadata.entry_point))
                        .with_detail("segment_count", metadata.segments.len().to_string()),
                ]),
            ]);
        };

        let mut reasons = Vec::new();

        if !segment.is_executable() {
            reasons.push(String::from(
                "entry point resolves to a non-executable segment",
            ));
        }
        if segment.is_writable() {
            reasons.push(String::from("entry point resolves to a writable segment"));
        }
        if segment.segment_type != "LOAD" {
            reasons.push(String::from("entry point resolves to a non-LOAD segment"));
        }

        if reasons.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "elf_suspicious_entry_point_location",
                "Suspicious ELF entry point location",
                Severity::Medium,
                self.id(),
                format!(
                    "Entry point 0x{:x} resolves to segment {} @ 0x{:x} ({}), which is unusual because {}.",
                    metadata.entry_point,
                    segment.segment_type,
                    segment.virtual_address,
                    segment.permissions_label(),
                    reasons.join("; ")
                ),
                25,
            )
            .with_evidence(vec![
                Evidence::heuristic("The ELF entry point maps to a segment with unusual execution characteristics")
                    .with_detail("entry_point", format!("0x{:x}", metadata.entry_point))
                    .with_detail("segment_type", &segment.segment_type)
                    .with_detail("segment_virtual_address", format!("0x{:x}", segment.virtual_address))
                    .with_detail("segment_virtual_size", format!("0x{:x}", segment.virtual_size))
                    .with_detail("permissions", segment.permissions_label())
                    .with_detail("reasons", reasons.join("; ")),
            ]),
        ])
    }
}
