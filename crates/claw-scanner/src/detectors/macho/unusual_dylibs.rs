// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct UnusualMachoDylibsDetector;

impl Detector for UnusualMachoDylibsDetector {
    fn id(&self) -> &'static str {
        "macho.unusual_dylibs"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Macho))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.macho_metadata else {
            return Ok(Vec::new());
        };

        let suspicious_libraries: Vec<String> = metadata
            .slices
            .iter()
            .flat_map(|slice| {
                slice
                    .dylibs
                    .iter()
                    .filter_map(|library| {
                        suspicious_dylib_rationale(library).map(|rationale| {
                            format!("{}::{library} ({rationale})", slice.architecture)
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        if suspicious_libraries.is_empty() {
            return Ok(Vec::new());
        }

        Ok(vec![
            Finding::new(
                "macho_unusual_dylibs",
                "Suspicious Mach-O dylib dependencies",
                Severity::Low,
                self.id(),
                format!(
                    "Detected unusual Mach-O dylib dependencies: {}.",
                    suspicious_libraries.join(", ")
                ),
                20,
            )
            .with_evidence(vec![Evidence::heuristic(
                "One or more Mach-O dylib load commands matched a suspicious naming or path policy",
            )
            .with_detail("dylibs", suspicious_libraries.join(", "))
            .with_detail("count", suspicious_libraries.len().to_string())]),
        ])
    }
}

fn suspicious_dylib_rationale(library: &str) -> Option<&'static str> {
    let normalized = library.to_ascii_lowercase();

    const NAME_RULES: &[(&str, &str)] = &[
        ("frida", "commonly associated with runtime instrumentation"),
        (
            "substrate",
            "commonly associated with code injection or hooking",
        ),
        (
            "substitute",
            "commonly associated with code injection or hooking",
        ),
        ("hook", "explicitly references hooking functionality"),
        ("inject", "explicitly references injection functionality"),
        ("keylog", "explicitly references keylogging functionality"),
    ];

    if let Some((_, reason)) = NAME_RULES
        .iter()
        .find(|(needle, _)| normalized.contains(needle))
    {
        return Some(*reason);
    }

    const PATH_PREFIXES: &[(&str, &str)] = &[
        ("/tmp/", "loads a dylib from a temporary directory"),
        ("/private/tmp/", "loads a dylib from a temporary directory"),
        ("/var/tmp/", "loads a dylib from a temporary directory"),
        (
            "/users/shared/",
            "loads a dylib from a user-writable shared directory",
        ),
    ];

    PATH_PREFIXES
        .iter()
        .find(|(prefix, _)| normalized.starts_with(prefix))
        .map(|(_, reason)| *reason)
}
