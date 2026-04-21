// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    app::config::SuspiciousImportRule,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution},
};

pub(crate) struct SuspiciousPeImportsDetector;

impl Detector for SuspiciousPeImportsDetector {
    fn id(&self) -> &'static str {
        "pe.suspicious_imports"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };
        let mut findings = Vec::new();

        for import in &metadata.imports {
            for rule in &context.config.detectors.pe.suspicious_imports {
                if matches_import_name(&import.name, &rule.name) {
                    findings.push(
                        Finding::new(
                            suspicious_import_id(rule),
                            "Suspicious PE import",
                            rule.severity,
                            self.id(),
                            format!(
                                "Imported {}!{}, which is {}.",
                                import.library, import.name, rule.reason
                            ),
                            rule.score,
                        )
                        .with_evidence(vec![
                            Evidence::heuristic(
                                "PE import matched a suspicious import policy rule",
                            )
                            .with_detail("import", format!("{}!{}", import.library, import.name))
                            .with_detail("rule", &rule.name)
                            .with_detail("rationale", &rule.reason),
                        ]),
                    );
                }
            }
        }

        Ok(findings)
    }
}

fn suspicious_import_id(rule: &SuspiciousImportRule) -> String {
    let suffix: String = rule
        .name
        .chars()
        .map(|character: char| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();

    format!("pe_suspicious_import_{suffix}")
}

fn matches_import_name(name: &str, target: &str) -> bool {
    if target == "LoadLibrary" {
        name.eq_ignore_ascii_case("LoadLibrary")
            || name.eq_ignore_ascii_case("LoadLibraryA")
            || name.eq_ignore_ascii_case("LoadLibraryW")
    } else {
        name.eq_ignore_ascii_case(target)
    }
}
