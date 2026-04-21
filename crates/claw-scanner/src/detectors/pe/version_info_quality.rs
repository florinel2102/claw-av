// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, PeVersionInfo, Severity},
};

pub(crate) struct PeVersionInfoQualityDetector;

impl Detector for PeVersionInfoQualityDetector {
    fn id(&self) -> &'static str {
        "pe.version_info_quality"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        if !metadata.has_resources {
            return Ok(Vec::new());
        }

        let Some(version_info) = metadata.version_info.as_ref() else {
            return Ok(vec![
                Finding::new(
                    "pe_missing_version_info",
                    "Missing PE version info",
                    Severity::Low,
                    self.id(),
                    "The PE file contains resources but no VERSIONINFO resource was parsed. Missing version metadata can reduce traceability and is common in hastily built or tampered binaries."
                    ,
                    15,
                )
                .with_evidence(vec![
                    Evidence::heuristic("Resources are present, but no version metadata was extracted")
                        .with_detail("has_resources", "true")
                        .with_detail("has_version_info", "false"),
                ]),
            ]);
        };

        let issues = suspicious_version_info_issues(version_info);
        if issues.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "pe_suspicious_version_info",
                "Suspicious PE version info",
                Severity::Low,
                self.id(),
                format!(
                    "The PE version metadata looks suspicious: {}.",
                    issues.join("; ")
                ),
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic("Version metadata contains placeholder or low-quality values")
                    .with_detail("issues", issues.join("; ")),
            ]),
        ])
    }
}

fn suspicious_version_info_issues(version_info: &PeVersionInfo) -> Vec<String> {
    let mut issues = Vec::new();
    let descriptive_fields = [
        ("CompanyName", version_info.company_name.as_deref()),
        ("FileDescription", version_info.file_description.as_deref()),
        ("ProductName", version_info.product_name.as_deref()),
        (
            "OriginalFilename",
            version_info.original_filename.as_deref(),
        ),
        ("InternalName", version_info.internal_name.as_deref()),
    ];

    let missing_descriptive_count = descriptive_fields
        .iter()
        .filter(|(_, value)| value.is_none_or(|value| value.trim().is_empty()))
        .count();
    if missing_descriptive_count >= 4 {
        issues.push(String::from(
            "most descriptive version fields are missing or empty",
        ));
    }

    for (field, value) in descriptive_fields {
        let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
            continue;
        };
        if looks_like_placeholder(value) {
            issues.push(format!("{field} uses a placeholder-like value ({value})"));
        }
    }

    if version_info.file_version.as_deref() == Some("0.0.0.0") {
        issues.push(String::from("FileVersion is 0.0.0.0"));
    }
    if version_info.product_version.as_deref() == Some("0.0.0.0") {
        issues.push(String::from("ProductVersion is 0.0.0.0"));
    }

    issues
}

fn looks_like_placeholder(value: &str) -> bool {
    let normalized = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();

    matches!(
        normalized.as_str(),
        "test"
            | "sample"
            | "example"
            | "dummy"
            | "temp"
            | "todo"
            | "unknown"
            | "na"
            | "none"
            | "placeholder"
    )
}
