// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct RwxMachoSegmentsDetector;

impl Detector for RwxMachoSegmentsDetector {
    fn id(&self) -> &'static str {
        "macho.rwx_segments"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        let rwx_segments: Vec<String> = metadata
            .slices
            .iter()
            .flat_map(|slice| {
                if slice.file_type == "object" && slice.object_layout_issues().is_empty() {
                    return Vec::new();
                }

                slice
                    .segments
                    .iter()
                    .filter(|segment| segment.is_executable() && segment.is_writable())
                    .map(|segment| {
                        format!(
                            "{}::{} @ 0x{:x} ({})",
                            slice.architecture,
                            segment.name,
                            segment.virtual_address,
                            segment.permissions_label()
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        if rwx_segments.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "macho_rwx_segments",
                "Executable and writable Mach-O segments",
                Severity::High,
                self.id(),
                format!(
                    "Detected Mach-O segments that are both writable and executable: {}. RWX segments are commonly abused for shellcode staging, unpacking, or self-modifying code.",
                    rwx_segments.join(", ")
                ),
                35,
            )
            .with_evidence(vec![
                Evidence::heuristic("One or more Mach-O segments combine writable and executable permissions")
                    .with_detail("rwx_segments", rwx_segments.join(", "))
                    .with_detail("count", rwx_segments.len().to_string()),
            ]),
        ])
    }
}
