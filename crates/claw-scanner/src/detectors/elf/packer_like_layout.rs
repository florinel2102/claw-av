// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, ElfSource, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct PackerLikeElfLayoutDetector;

impl Detector for PackerLikeElfLayoutDetector {
    fn id(&self) -> &'static str {
        "elf.packer_like_layout"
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

        let load_segments: Vec<_> = metadata
            .segments
            .iter()
            .filter(|segment| segment.segment_type == "LOAD")
            .collect();
        let executable_load_segments: Vec<String> = load_segments
            .iter()
            .filter(|segment| segment.is_executable())
            .map(|segment| {
                format!(
                    "0x{:x} ({})",
                    segment.virtual_address,
                    segment.permissions_label()
                )
            })
            .collect();

        if load_segments.len() != 2 || executable_load_segments.len() < 2 {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "elf_packer_like_layout",
                "Packer-like ELF layout",
                Severity::Medium,
                self.id(),
                format!(
                    "The ELF image uses a sectionless two-stage layout with exactly two LOAD segments, both executable ({}). Minimal dual-LOAD executable layouts are common in packed or manually crafted ELF stubs.",
                    executable_load_segments.join(", ")
                ),
                25,
            )
            .with_evidence(vec![
                Evidence::heuristic("The ELF layout matches a minimal stub-and-payload pattern often seen in packers")
                    .with_detail("elf_source", metadata.source.label())
                    .with_detail("load_segment_count", load_segments.len().to_string())
                    .with_detail("executable_load_segments", executable_load_segments.join(", "))
                    .with_detail("has_section_headers", metadata.has_section_headers.to_string()),
            ]),
        ])
    }
}
