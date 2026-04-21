// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct SuspiciousElfNeededLibrariesDetector;

impl Detector for SuspiciousElfNeededLibrariesDetector {
    fn id(&self) -> &'static str {
        "elf.suspicious_needed_libraries"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };

        let suspicious_libraries: Vec<String> = metadata
            .needed_libraries
            .iter()
            .filter_map(|library| {
                suspicious_library_rationale(library)
                    .map(|rationale| format!("{library} ({rationale})"))
            })
            .collect();

        if suspicious_libraries.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "elf_suspicious_needed_libraries",
                "Suspicious ELF needed libraries",
                Severity::Low,
                self.id(),
                format!(
                    "The ELF binary declares unusual runtime dependencies: {}.",
                    suspicious_libraries.join(", ")
                ),
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic(
                    "One or more DT_NEEDED libraries matched a suspicious naming policy",
                )
                .with_detail("libraries", suspicious_libraries.join(", "))
                .with_detail("count", suspicious_libraries.len().to_string()),
            ]),
        ])
    }
}

fn suspicious_library_rationale(library: &str) -> Option<&'static str> {
    let normalized = library.to_ascii_lowercase();

    const RULES: &[(&str, &str)] = &[
        (
            "processhider",
            "commonly associated with LD_PRELOAD process hiding",
        ),
        ("rootkit", "explicitly references rootkit functionality"),
        ("keylog", "explicitly references keylogging functionality"),
        ("inject", "suggests runtime injection functionality"),
        ("preload", "suggests LD_PRELOAD-style interposition"),
    ];

    RULES
        .iter()
        .find(|(e_library, _)| normalized.contains(e_library))
        .map(|(_, reason)| *reason)
}
