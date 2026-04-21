// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct IocHashDetector;

impl Detector for IocHashDetector {
    fn id(&self) -> &'static str {
        "ioc.sha256_match"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::signature()
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(ioc_database) = context.ioc_database else {
            return Ok(Vec::new());
        };

        if let Some(record) = ioc_database.find_sha256(context.sha256) {
            Ok(vec![
                Finding::new(
                    "ioc_sha256_match",
                    "IOC SHA-256 match",
                    Severity::Critical,
                    self.id(),
                    format!(
                        "The file SHA-256 matched an IOC entry from {}.",
                        record.source_path()
                    ),
                    70,
                )
                .with_evidence(vec![
                    Evidence::signature("SHA-256 matched an IOC entry from the loaded database")
                        .with_detail("algorithm", "sha256")
                        .with_detail("value", context.sha256)
                        .with_detail("source", record.source_path()),
                ]),
            ])
        } else {
            Ok(Vec::new())
        }
    }
}
