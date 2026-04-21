// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct PeOverlayDataDetector;

impl Detector for PeOverlayDataDetector {
    fn id(&self) -> &'static str {
        "pe.overlay_data"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };
        if metadata.overlay_size == 0 {
            return Ok(Vec::new());
        }

        let overlay_offset = metadata.overlay_offset.unwrap_or_default();

        Ok(vec![
            Finding::new(
                "pe_overlay_data",
                "PE overlay data",
                Severity::Low,
                self.id(),
                format!(
                    "Detected {} bytes of overlay data appended after the last declared PE section at file offset 0x{overlay_offset:08x}. Overlay data can contain appended payloads, configuration, or installer stubs.",
                    metadata.overlay_size
                ),
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic("The PE file contains trailing bytes beyond the last section")
                    .with_detail("overlay_offset", format!("0x{overlay_offset:08x}"))
                    .with_detail("overlay_size_bytes", metadata.overlay_size.to_string()),
            ]),
        ])
    }
}
