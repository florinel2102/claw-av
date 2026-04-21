// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
    infra::entropy,
};

pub(crate) struct HighEntropyPeSectionsDetector;

impl Detector for HighEntropyPeSectionsDetector {
    fn id(&self) -> &'static str {
        "pe.high_entropy_sections"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };
        let Some(file_bytes) = context.file_bytes else {
            return Ok(Vec::new());
        };

        let threshold = context.config.detectors.pe.high_entropy_threshold;
        let min_section_size = context.config.detectors.pe.min_entropy_section_size;

        let flagged_sections: Vec<String> = metadata
            .sections
            .iter()
            .filter_map(|section| {
                let offset = usize::try_from(section.raw_offset).ok()?;
                let size = usize::try_from(section.raw_size).ok()?;
                if size < min_section_size {
                    return None;
                }

                let end = offset.checked_add(size)?;
                let section_bytes = file_bytes.get(offset..end)?;
                let value = entropy::shannon_entropy(section_bytes);

                (value >= threshold).then(|| format!("{} ({value:.2})", section.name))
            })
            .collect();

        if flagged_sections.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![Finding::new(
            "pe_high_entropy_sections",
            "High-entropy PE sections",
            Severity::Medium,
            self.id(),
            format!(
                "Detected PE sections with unusually high entropy, which can indicate packing, encryption, or embedded payloads: {}.",
                flagged_sections.join(", ")
            ),
            30,
        )
        .with_evidence(vec![
            Evidence::heuristic("Detected PE sections whose entropy exceeded the configured threshold")
                .with_detail("threshold", format!("{threshold:.2}"))
                .with_detail("flagged_sections", flagged_sections.join(", ")),
        ])])
    }
}
