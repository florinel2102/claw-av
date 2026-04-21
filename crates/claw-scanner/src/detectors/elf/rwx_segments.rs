// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct RwxElfSegmentsDetector;

impl Detector for RwxElfSegmentsDetector {
    fn id(&self) -> &'static str {
        "elf.rwx_segments"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };

        let rwx_segments: Vec<String> = metadata
            .segments
            .iter()
            .filter(|segment| segment.is_executable() && segment.is_writable())
            .map(|segment| {
                format!(
                    "{} @ 0x{:x} ({})",
                    segment.segment_type,
                    segment.virtual_address,
                    segment.permissions_label()
                )
            })
            .collect();

        if rwx_segments.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "elf_rwx_segments",
                "Executable and writable ELF segments",
                Severity::High,
                self.id(),
                format!(
                    "Detected ELF segments that are both writable and executable: {}. RWX segments are commonly abused for shellcode staging, unpacking, or self-modifying code.",
                    rwx_segments.join(", ")
                ),
                35,
            )
            .with_evidence(vec![
                Evidence::heuristic("One or more ELF segments combine writable and executable permissions")
                    .with_detail("rwx_segments", rwx_segments.join(", "))
                    .with_detail("count", rwx_segments.len().to_string()),
            ]),
        ])
    }
}
