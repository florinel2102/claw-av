// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, MachoSource, Severity},
};

pub(crate) struct PackerLikeMachoLayoutDetector;

impl Detector for PackerLikeMachoLayoutDetector {
    fn id(&self) -> &'static str {
        "macho.packer_like_layout"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        if metadata.source != MachoSource::Strict {
            return Ok(Vec::new());
        }

        let suspicious_slices: Vec<String> = metadata
            .slices
            .iter()
            .filter_map(|slice| {
                if slice.file_type != "execute"
                    || slice.has_code_signature
                    || !slice.dylibs.is_empty()
                {
                    return None;
                }

                if slice.segments.len() != 2 {
                    return None;
                }

                let executable_segments: Vec<_> = slice
                    .segments
                    .iter()
                    .filter(|segment| segment.is_executable())
                    .collect();
                if executable_segments.len() != 2 {
                    return None;
                }
                if executable_segments
                    .iter()
                    .any(|segment| segment.is_writable())
                {
                    return None;
                }

                let extra_segments: Vec<String> = executable_segments
                    .iter()
                    .filter(|segment| segment.name != "__TEXT")
                    .map(|segment| {
                        format!(
                            "{} @ 0x{:x} ({})",
                            segment.name,
                            segment.virtual_address,
                            segment.permissions_label()
                        )
                    })
                    .collect();

                if extra_segments.is_empty() {
                    return None;
                }

                Some(format!(
                    "{} [{}]",
                    slice.architecture,
                    extra_segments.join(", ")
                ))
            })
            .collect();

        if suspicious_slices.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "macho_packer_like_layout",
                "Packer-like Mach-O layout",
                Severity::Medium,
                self.id(),
                format!(
                    "Detected a minimal Mach-O layout with exactly two executable segments and an extra executable payload segment outside __TEXT: {}. Small dual-executable layouts without dylibs or code signatures are common in packed or manually crafted Mach-O stubs.",
                    suspicious_slices.join(", ")
                ),
                25,
            )
            .with_evidence(vec![
                Evidence::heuristic(
                    "The Mach-O slice matches a minimal stub-and-payload executable layout often seen in packers",
                )
                .with_detail("macho_source", metadata.source.label())
                .with_detail("slices", suspicious_slices.join(", "))
                .with_detail("count", suspicious_slices.len().to_string()),
            ]),
        ])
    }
}
