// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct ElfHeadersDetector;

impl Detector for ElfHeadersDetector {
    fn id(&self) -> &'static str {
        "elf.headers"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };

        let segment_summary = if metadata.segments.is_empty() {
            String::from("none")
        } else {
            metadata
                .segments
                .iter()
                .take(4)
                .map(|segment| format!("{} {}", segment.segment_type, segment.permissions_label()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let needed_libraries = if metadata.needed_libraries.is_empty() {
            String::from("none")
        } else {
            metadata.needed_libraries.join(", ")
        };
        let interpreter = metadata.interpreter.as_deref().unwrap_or("none");

        Ok(vec![Finding::new(
            "elf_headers_parsed",
            "ELF headers parsed",
            Severity::Info,
            self.id(),
            format!(
                "Detected {} {} {} {} binary. Entry point: 0x{:x}. Interpreter: {}. Segments ({}): {}. Needed libraries ({}): {}. Section headers: {} ({}).",
                metadata.class,
                metadata.endianness,
                metadata.architecture,
                metadata.file_type,
                metadata.entry_point,
                interpreter,
                metadata.segments.len(),
                segment_summary,
                metadata.needed_libraries.len(),
                needed_libraries,
                if metadata.has_section_headers {
                    "present"
                } else {
                    "missing"
                },
                metadata.section_count
            ),
            0,
        )
        .with_evidence(vec![
            Evidence::heuristic("Parsed ELF metadata and extracted segment and runtime linker information")
                .with_detail("class", &metadata.class)
                .with_detail("source", metadata.source.label())
                .with_detail("endianness", &metadata.endianness)
                .with_detail("architecture", &metadata.architecture)
                .with_detail("file_type", &metadata.file_type)
                .with_detail("entry_point", format!("0x{:x}", metadata.entry_point))
                .with_detail(
                    "interpreter",
                    metadata.interpreter.as_deref().unwrap_or("none"),
                )
                .with_detail("segment_count", metadata.segments.len().to_string())
                .with_detail("section_count", metadata.section_count.to_string())
                .with_detail(
                    "has_section_headers",
                    metadata.has_section_headers.to_string(),
                )
                .with_detail(
                    "needed_library_count",
                    metadata.needed_libraries.len().to_string(),
                ),
        ])])
    }
}
