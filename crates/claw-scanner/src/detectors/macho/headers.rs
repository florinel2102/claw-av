// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct MachoHeadersDetector;

impl Detector for MachoHeadersDetector {
    fn id(&self) -> &'static str {
        "macho.headers"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        let slice_summary = metadata
            .slices
            .iter()
            .take(3)
            .map(|slice| {
                let segment_summary = if slice.segments.is_empty() {
                    String::from("none")
                } else {
                    slice
                        .segments
                        .iter()
                        .take(3)
                        .map(|segment| format!("{} {}", segment.name, segment.permissions_label()))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let dylibs = if slice.dylibs.is_empty() {
                    String::from("none")
                } else {
                    slice.dylibs.join(", ")
                };

                format!(
                    "{} {} {} {} @ 0x{:x}, code signature: {}, dylibs ({}): {}, segments ({}): {}",
                    slice.architecture,
                    if slice.is_64 { "64-bit" } else { "32-bit" },
                    slice.endianness,
                    slice.file_type,
                    slice.entry_point,
                    if slice.has_code_signature {
                        "present"
                    } else {
                        "absent"
                    },
                    slice.dylibs.len(),
                    dylibs,
                    slice.segments.len(),
                    segment_summary
                )
            })
            .collect::<Vec<_>>()
            .join("; ");

        Ok(vec![Finding::new(
            "macho_headers_parsed",
            "Mach-O headers parsed",
            Severity::Info,
            self.id(),
            format!(
                "Detected {} Mach-O image with {} slice(s): {}.",
                if metadata.is_universal {
                    "universal"
                } else {
                    "thin"
                },
                metadata.slices.len(),
                slice_summary
            ),
            0,
        )
        .with_evidence(vec![
            Evidence::heuristic("Parsed Mach-O metadata and extracted slice, segment, and dynamic library information")
                .with_detail("source", metadata.source.label())
                .with_detail("is_universal", metadata.is_universal.to_string())
                .with_detail("slice_count", metadata.slices.len().to_string()),
        ])])
    }
}
