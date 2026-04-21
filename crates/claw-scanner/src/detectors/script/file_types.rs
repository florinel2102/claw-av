// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct ScriptFileTypeDetector;

impl Detector for ScriptFileTypeDetector {
    fn id(&self) -> &'static str {
        "script.file_type"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Script))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(script_kind) = context.script_kind else {
            return Ok(Vec::new());
        };
        // This detector stays extension-only on purpose so scripts always get a cheap
        // family label even when deeper script analysis is disabled, skipped, or fails.
        let extension = context.file.extension.as_deref().unwrap_or("unknown");

        Ok(vec![
            Finding::new(
                format!("script_type_{}", script_kind.finding_suffix()),
                format!("Detected {}", script_kind.label()),
                Severity::Info,
                self.id(),
                format!(
                    "Recognized {} based on the .{} file extension.",
                    script_kind.label(),
                    extension
                ),
                0,
            )
            .with_evidence(vec![
                Evidence::heuristic("Matched the file extension to a supported script family")
                    .with_detail("script_type", script_kind.label())
                    .with_detail("extension", extension),
            ]),
        ])
    }
}
