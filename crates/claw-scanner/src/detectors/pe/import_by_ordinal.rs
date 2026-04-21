// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct PeImportByOrdinalDetector;

impl Detector for PeImportByOrdinalDetector {
    fn id(&self) -> &'static str {
        "pe.import_by_ordinal"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let ordinal_imports: Vec<String> = metadata
            .imports
            .iter()
            .filter(|import| import.name.starts_with("ordinal:"))
            .map(|import| format!("{}!{}", import.library, import.name))
            .collect();

        if ordinal_imports.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "pe_import_by_ordinal",
                "PE import-by-ordinal usage",
                Severity::Low,
                self.id(),
                format!(
                    "Detected PE imports resolved by ordinal instead of API name: {}. Import-by-ordinal can reduce transparency and is more common in packed, stripped, or hand-crafted binaries.",
                    ordinal_imports.join(", ")
                ),
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic("One or more imported APIs are referenced by ordinal")
                    .with_detail("ordinal_imports", ordinal_imports.join(", "))
                    .with_detail("count", ordinal_imports.len().to_string()),
            ]),
        ])
    }
}
