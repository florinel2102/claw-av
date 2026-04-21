// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct RwxPeSectionsDetector;

impl Detector for RwxPeSectionsDetector {
    fn id(&self) -> &'static str {
        "pe.rwx_sections"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let rwx_sections: Vec<String> = metadata
            .sections
            .iter()
            .filter(|section| section.is_executable() && section.is_writable())
            .map(|section| format!("{} ({})", section.name, section.permissions_label()))
            .collect();

        if rwx_sections.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "pe_rwx_sections",
                "Executable and writable PE sections",
                Severity::High,
                self.id(),
                format!(
                    "Detected PE sections that are both writable and executable: {}. RWX sections are commonly abused for shellcode staging, unpacking, or self-modifying code.",
                    rwx_sections.join(", ")
                ),
                35,
            )
            .with_evidence(vec![
                Evidence::heuristic("One or more PE sections combine writable and executable permissions")
                    .with_detail("rwx_sections", rwx_sections.join(", "))
                    .with_detail("count", rwx_sections.len().to_string()),
            ]),
        ])
    }
}
