// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, PeSection, Severity},
};

pub(crate) struct SuspiciousPeEntryPointLocationDetector;

impl Detector for SuspiciousPeEntryPointLocationDetector {
    fn id(&self) -> &'static str {
        "pe.entry_point_location"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };
        let Some(section) = metadata
            .sections
            .iter()
            .find(|section| section.contains_rva(metadata.entry_point))
        else {
            return Ok(Vec::new());
        };

        let mut reasons = Vec::new();

        if !section.is_executable() {
            reasons.push("entry point resolves to a non-executable section");
        }
        if section.is_writable() {
            reasons.push("entry point resolves to a writable section");
        }
        if let Some(rationale) = unusual_entry_point_section_rationale(section) {
            reasons.push(rationale);
        }

        if reasons.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![Finding::new(
            "pe_suspicious_entry_point_location",
            "Suspicious PE entry point location",
            Severity::Medium,
            self.id(),
            format!(
                "Entry point 0x{:08x} resolves to section {} ({}), which is unusual because {}.",
                metadata.entry_point,
                section.name,
                section.permissions_label(),
                reasons.join("; ")
            ),
            25,
        )
        .with_evidence(vec![Evidence::heuristic(
            "The PE entry point maps to a section with unusual execution characteristics",
        )
        .with_detail("entry_point", format!("0x{:08x}", metadata.entry_point))
        .with_detail("section", &section.name)
        .with_detail("permissions", section.permissions_label())
        .with_detail("reasons", reasons.join("; "))])])
    }
}

fn unusual_entry_point_section_rationale(section: &PeSection) -> Option<&'static str> {
    match normalize_section_name(&section.name).as_str() {
        "data" | "rdata" | "idata" | "rsrc" | "reloc" | "edata" | "bss" => {
            Some("entry point is inside a non-code section")
        }
        "upx0" | "upx1" | "upx2" | "packed" | "aspack" | "vmp0" | "vmp1" | "themida" => Some(
            "entry point is inside a section name commonly associated with packers or protectors",
        ),
        _ => None,
    }
}

fn normalize_section_name(name: &str) -> String {
    name.trim().trim_start_matches('.').to_ascii_lowercase()
}
