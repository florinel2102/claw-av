// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, PeSection, Severity},
};

pub(crate) struct SuspiciousPeSectionPermissionsDetector;

impl Detector for SuspiciousPeSectionPermissionsDetector {
    fn id(&self) -> &'static str {
        "pe.section_permissions"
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
                suspicious_permission_rationale(section).map(|rationale| {
                    format!(
                        "{} ({}, {})",
                        section.name,
                        section.permissions_label(),
                        rationale
                    )
                })
            })
            .collect();

        if flagged_sections.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "pe_suspicious_section_permissions",
                "Suspicious PE section permissions",
                Severity::Medium,
                self.id(),
                format!(
                    "Detected unusual PE section permissions that can indicate tampering, unpacking stubs, or misclassified content: {}.",
                    flagged_sections.join(", ")
                ),
                25,
            )
            .with_evidence(vec![
                Evidence::heuristic("One or more PE sections have permissions inconsistent with their conventional role")
                    .with_detail("flagged_sections", flagged_sections.join(", "))
                    .with_detail("count", flagged_sections.len().to_string()),
            ]),
        ])
    }
}

fn suspicious_permission_rationale(section: &PeSection) -> Option<&'static str> {
    let normalized = normalize_section_name(&section.name);

    match normalized.as_str() {
        "text" | "code" => {
            if section.is_writable() {
                Some("code section is writable")
            } else if !section.is_executable() {
                Some("code section is not executable")
            } else {
                None
            }
        }
        "data" | "rdata" | "idata" | "rsrc" | "reloc" | "edata" | "pdata" => section
            .is_executable()
            .then_some("data-oriented section is executable"),
        _ => None,
    }
}

fn normalize_section_name(name: &str) -> String {
    name.trim().trim_start_matches('.').to_ascii_lowercase()
}
