// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct SuspiciousMachoEntryPointLocationDetector;

impl Detector for SuspiciousMachoEntryPointLocationDetector {
    fn id(&self) -> &'static str {
        "macho.entry_point_location"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        let suspicious_slices: Vec<String> = metadata
            .slices
            .iter()
            .filter_map(|slice| {
                if slice.file_type != "execute" {
                    return None;
                }
                if slice.segments.is_empty() {
                    return None;
                }

                let entry_segment = slice
                    .segments
                    .iter()
                    .find(|segment| {
                        segment.name == "__TEXT"
                            && segment.contains_virtual_address(slice.entry_point)
                    })
                    .or_else(|| {
                        slice
                            .segments
                            .iter()
                            .find(|segment| segment.contains_virtual_address(slice.entry_point))
                    });

                let Some(segment) = entry_segment else {
                    return Some(format!(
                        "{} entry point 0x{:x} does not resolve to any parsed segment",
                        slice.architecture, slice.entry_point
                    ));
                };

                let mut reasons = Vec::new();
                if !segment.is_executable() {
                    reasons.push("entry point resolves to a non-executable segment");
                }
                if segment.is_writable() {
                    reasons.push("entry point resolves to a writable segment");
                }
                if segment.name != "__TEXT" {
                    reasons.push("entry point resolves outside the __TEXT segment");
                }
                if reasons.is_empty() {
                    return None;
                }

                Some(format!(
                    "{} entry point 0x{:x} resolves to {} @ 0x{:x} ({}) because {}",
                    slice.architecture,
                    slice.entry_point,
                    segment.name,
                    segment.virtual_address,
                    segment.permissions_label(),
                    reasons.join("; ")
                ))
            })
            .collect();

        if suspicious_slices.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "macho_suspicious_entry_point_location",
                "Suspicious Mach-O entry point location",
                Severity::Medium,
                self.id(),
                format!(
                    "Detected unusual Mach-O entry point placement: {}.",
                    suspicious_slices.join("; ")
                ),
                25,
            )
            .with_evidence(vec![Evidence::heuristic(
                "The Mach-O entry point maps to a segment with unusual execution characteristics",
            )
            .with_detail("issues", suspicious_slices.join("; "))
            .with_detail("slice_count", metadata.slices.len().to_string())]),
        ])
    }
}
