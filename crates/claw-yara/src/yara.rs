// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError, Result,
    domain::{Severity, YaraMatch, YaraValueSource},
};
use std::{fs, path::Path};
use tracing::{debug, info};
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};
pub struct YaraEngine {
    rules: &'static Rules,
}

pub fn compile_engine(path: &Path) -> Result<YaraEngine> {
    info!(rules_path = %path.display(), "compiling YARA rules");
    let report = crate::rules::validate_rules(path)?;
    if report.has_errors() {
        return Err(ClawError::RuleValidationFailed {
            errors: report.error_count(),
        });
    }

    let mut compiler = Compiler::new();
    for (namespace, file_path) in crate::rules::rule_files(path)? {
        let source = fs::read_to_string(&file_path).map_err(|source| ClawError::Io {
            path: file_path.clone(),
            source,
        })?;
        compiler
            .new_namespace(&namespace)
            .add_source(
                SourceCode::from(source.as_str()).with_origin(&file_path.display().to_string()),
            )
            .map_err(|error| ClawError::YaraCompile {
                path: file_path.clone(),
                message: error.to_string(),
            })?;
    }

    let rules = compiler.build();
    let rules = Box::leak(Box::new(rules));
    info!(rules_path = %path.display(), "compiled YARA rules successfully");

    Ok(YaraEngine { rules })
}

impl YaraEngine {
    #[allow(dead_code)]
    pub fn scan_file(&self, path: &Path) -> Result<Vec<YaraMatch>> {
        let bytes = fs::read(path).map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        self.scan_bytes(&path.display().to_string(), &bytes)
    }

    pub fn scan_bytes(&self, source_name: &str, bytes: &[u8]) -> Result<Vec<YaraMatch>> {
        debug!(source = source_name, "running YARA scan");
        let mut scanner = Scanner::new(self.rules);
        let results = scanner.scan(bytes).map_err(|error| ClawError::YaraScan {
            path: Path::new(source_name).to_path_buf(),
            message: error.to_string(),
        })?;
        let mut matches = Vec::new();

        for rule in results.matching_rules() {
            let mut severity = Severity::Medium;
            let mut severity_source = YaraValueSource::Default;
            let mut score = 35;
            let mut score_source = YaraValueSource::Default;
            let mut description = None;

            for (key, value) in rule.metadata() {
                match key {
                    "severity" => {
                        if let MetaValue::String(raw) = value {
                            severity = parse_severity(raw);
                            severity_source = YaraValueSource::Meta;
                        }
                    }
                    "score" => match value {
                        MetaValue::Integer(raw) => {
                            if let Ok(parsed) = u32::try_from(raw) {
                                score = parsed;
                                score_source = YaraValueSource::Meta;
                            }
                        }
                        MetaValue::String(raw) => {
                            if let Ok(parsed) = raw.parse::<u32>() {
                                score = parsed;
                                score_source = YaraValueSource::Meta;
                            }
                        }
                        _ => {}
                    },
                    "description" => {
                        if let MetaValue::String(raw) = value {
                            description = Some(raw.to_string());
                        }
                    }
                    _ => {}
                }
            }

            let tags = rule.tags().map(|tag| tag.identifier().to_owned()).collect();
            let matched_patterns = rule
                .patterns()
                .filter_map(|pattern| {
                    (pattern.matches().len() > 0).then(|| pattern.identifier().to_owned())
                })
                .collect();

            matches.push(YaraMatch {
                namespace: rule.namespace().to_owned(),
                rule_name: rule.identifier().to_owned(),
                tags,
                matched_patterns,
                severity,
                severity_source,
                score,
                score_source,
                description,
            });
        }
        debug!(
            source = source_name,
            matches = matches.len(),
            "completed YARA scan"
        );

        Ok(matches)
    }
}

fn parse_severity(raw: &str) -> Severity {
    match raw.to_ascii_lowercase().as_str() {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Medium,
    }
}
