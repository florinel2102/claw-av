// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, ScriptKind, Severity},
};

use super::{
    analysis::analyze_script_text,
    common::{ScriptSignalCategory, with_common_script_evidence},
};

pub(crate) struct ScriptObfuscationDetector;

impl Detector for ScriptObfuscationDetector {
    fn id(&self) -> &'static str {
        "script.obfuscation"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Script))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(script_kind) = context.script_kind else {
            return Ok(Vec::new());
        };

        let Some(script_text) = context.script_text else {
            return Ok(Vec::new());
        };

        // PowerShell already has a dedicated detector with richer family-specific coverage.
        if matches!(script_kind, ScriptKind::PowerShell) {
            return Ok(Vec::new());
        }

        let analysis = analyze_script_text(script_kind, script_text);
        let markers: Vec<&'static str> = analysis
            .obfuscation_signals
            .iter()
            .map(|signal| signal.label())
            .collect();
        // A single marker is too noisy for generic scripts; require multiple signals before
        // producing a medium-severity obfuscation finding.
        if markers.len() < 2 {
            return Ok(Vec::new());
        }

        let reason = format!(
            "The {} shows multiple obfuscation markers: {}.",
            script_kind.label().to_ascii_lowercase(),
            markers.join(", ")
        );

        Ok(vec![
            Finding::new(
                "script_obfuscation_markers",
                "Script obfuscation markers",
                Severity::Medium,
                self.id(),
                reason,
                20,
            )
            .with_evidence(vec![
                with_common_script_evidence(
                    Evidence::heuristic(
                        "Detected multiple script obfuscation markers across text layout and family-specific syntax",
                    )
                    .with_detail("markers", markers.join(", ")),
                    &analysis,
                    Some(&[ScriptSignalCategory::Obfuscation]),
                ),
            ]),
        ])
    }
}
