// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct AbnormalPeSectionsDetector;

impl Detector for AbnormalPeSectionsDetector {
    fn id(&self) -> &'static str {
        "pe.abnormal_sections"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let flagged_sections: Vec<String> = metadata
            .sections
            .iter()
            .filter_map(|section| {
                section_explanation(&section.name)
                    .map(|explanation| format!("{} ({})", section.name, explanation))
            })
            .collect();

        if flagged_sections.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![Finding::new(
            "pe_abnormal_section_names",
            "Abnormal PE section names",
            Severity::Low,
            self.id(),
            format!(
                "Detected section names commonly associated with packed or protected binaries: {}.",
                flagged_sections.join(", ")
            ),
            25,
        )
        .with_evidence(vec![Evidence::heuristic(
            "Detected PE sections commonly associated with packed binaries",
        )
        .with_detail("flagged_sections", flagged_sections.join(", "))
        .with_detail("count", flagged_sections.len().to_string())])])
    }
}

fn section_explanation(name: &str) -> Option<&'static str> {
    let normalized = name.trim().trim_start_matches('.').to_ascii_lowercase();

    match normalized.as_str() {
        "upx" | "upx0" | "upx1" | "upx2" => Some("often seen in UPX-packed binaries"),
        "aspack" | "adata" => Some("often seen in ASPack-packed binaries"),
        "petite" => Some("often seen in Petite-packed binaries"),
        "vmp0" | "vmp1" | "vmp2" | "themida" | "winlice" => {
            Some("often seen in protected binaries such as VMProtect or Themida")
        }
        "packed" | "pack" => Some("can indicate a generic packer stub or packed payload"),
        _ => None,
    }
}
