// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct EmptyFileDetector;

impl Detector for EmptyFileDetector {
    fn id(&self) -> &'static str {
        "core.empty_file"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Generic))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        if context.file.size == 0 {
            Ok(vec![
                Finding::new(
                    "empty_file",
                    "Empty file",
                    Severity::Info,
                    self.id(),
                    "The scanned file is empty. Verify that the sample was captured correctly.",
                    5,
                )
                .with_evidence(vec![
                    Evidence::heuristic("Observed a zero-byte file during scanning")
                        .with_detail("size_bytes", "0"),
                ]),
            ])
        } else {
            Ok(Vec::new())
        }
    }
}
