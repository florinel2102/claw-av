// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{Evidence, Finding, FindingAttribution, YaraMatch, YaraValueSource},
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct YaraMatchesDetector;

impl Detector for YaraMatchesDetector {
    fn id(&self) -> &'static str {
        "yara.matches"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::yara()
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(yara_engine) = context.yara_engine else {
            return Ok(Vec::new());
        };
        let source_name = context.file.path.to_string_lossy();
        let mut matched_rules = BTreeMap::new();

        if let Some(file_bytes) = context.file_bytes {
            merge_yara_matches(
                &mut matched_rules,
                yara_engine.scan_bytes(source_name.as_ref(), file_bytes)?,
                YARA_INPUT_FILE_BYTES,
            );
        } else {
            merge_yara_matches(
                &mut matched_rules,
                yara_engine.scan_file(&context.file.path)?,
                YARA_INPUT_FILE_BYTES,
            );
        }
        if let Some(script_text) = context.script_text {
            merge_yara_matches(
                &mut matched_rules,
                yara_engine.scan_bytes(
                    &format!("{}#decoded_script_text", source_name),
                    script_text.as_bytes(),
                )?,
                YARA_INPUT_SCRIPT_TEXT,
            );
        }

        Ok(matched_rules
            .into_iter()
            .map(|(_, matched_rule)| yara_match_to_finding(self.id(), matched_rule))
            .collect())
    }
}

const YARA_INPUT_FILE_BYTES: &str = "file_bytes";
const YARA_INPUT_SCRIPT_TEXT: &str = "decoded_script_text";

fn yara_match_to_finding(detector_id: &str, matched_rule: AggregatedYaraMatch) -> Finding {
    let scan_inputs = describe_scan_inputs(&matched_rule.scan_inputs);
    let title = format!(
        "YARA match: {}::{}",
        matched_rule.rule.namespace, matched_rule.rule.rule_name
    );
    let mut details = Vec::new();

    if let Some(description) = matched_rule.rule.description.as_deref() {
        details.push(description.to_owned());
    }
    if !matched_rule.rule.matched_patterns.is_empty() {
        details.push(format!(
            "Matched patterns: {}",
            matched_rule.rule.matched_patterns.join(", ")
        ));
    }
    if !matched_rule.rule.tags.is_empty() {
        details.push(format!("Tags: {}", matched_rule.rule.tags.join(", ")));
    }
    if matched_rule.rule.severity_source == YaraValueSource::Default {
        details.push(String::from("Severity fallback: medium"));
    }
    if matched_rule.rule.score_source == YaraValueSource::Default {
        details.push(String::from("Score fallback: 35"));
    }

    let reason = if details.is_empty() {
        format!(
            "Matched YARA rule {}::{} against {}.",
            matched_rule.rule.namespace, matched_rule.rule.rule_name, scan_inputs
        )
    } else {
        format!(
            "Matched YARA rule {}::{} against {}. {}.",
            matched_rule.rule.namespace,
            matched_rule.rule.rule_name,
            scan_inputs,
            details.join(". ")
        )
    };

    let severity_source = match matched_rule.rule.severity_source {
        YaraValueSource::Meta => "meta",
        YaraValueSource::Default => "default",
    };
    let score_source = match matched_rule.rule.score_source {
        YaraValueSource::Meta => "meta",
        YaraValueSource::Default => "default",
    };

    Finding::new(
        format!(
            "yara_{}_{}",
            matched_rule.rule.namespace.to_ascii_lowercase(),
            matched_rule.rule.rule_name.to_ascii_lowercase()
        ),
        title,
        matched_rule.rule.severity,
        detector_id,
        reason,
        matched_rule.rule.score,
    )
    .with_evidence(vec![
        Evidence::yara("Matched a YARA rule against the scanned content")
            .with_detail("namespace", &matched_rule.rule.namespace)
            .with_detail("rule_name", &matched_rule.rule.rule_name)
            .with_detail("scan_inputs", joined_scan_inputs(&matched_rule.scan_inputs))
            .with_detail(
                "matched_patterns",
                if matched_rule.rule.matched_patterns.is_empty() {
                    String::from("none")
                } else {
                    matched_rule.rule.matched_patterns.join(", ")
                },
            )
            .with_detail(
                "tags",
                if matched_rule.rule.tags.is_empty() {
                    String::from("none")
                } else {
                    matched_rule.rule.tags.join(", ")
                },
            )
            .with_detail("severity_source", severity_source)
            .with_detail("score_source", score_source)
            .with_detail(
                "description",
                matched_rule.rule.description.as_deref().unwrap_or("none"),
            ),
    ])
}

fn merge_yara_matches(
    merged_matches: &mut BTreeMap<(String, String), AggregatedYaraMatch>,
    matches: Vec<YaraMatch>,
    scan_input: &'static str,
) {
    for matched_rule in matches {
        let key = (
            matched_rule.namespace.clone(),
            matched_rule.rule_name.clone(),
        );

        if let Some(existing) = merged_matches.get_mut(&key) {
            existing.scan_inputs.insert(scan_input);
            merge_unique_values(
                &mut existing.rule.matched_patterns,
                matched_rule.matched_patterns,
            );
            merge_unique_values(&mut existing.rule.tags, matched_rule.tags);
            if existing.rule.description.is_none() {
                existing.rule.description = matched_rule.description;
            }
        } else {
            let mut scan_inputs = BTreeSet::new();
            scan_inputs.insert(scan_input);
            merged_matches.insert(
                key,
                AggregatedYaraMatch {
                    rule: matched_rule,
                    scan_inputs,
                },
            );
        }
    }
}

fn merge_unique_values(values: &mut Vec<String>, incoming: Vec<String>) {
    use std::collections::HashSet;

    //We cannot use & , because we modify the reference
    let mut seen: HashSet<String> = values.iter().cloned().collect();

    for candidate in incoming {
        if seen.insert(candidate.clone()) {
            values.push(candidate);
        }
    }
}

fn joined_scan_inputs(scan_inputs: &BTreeSet<&'static str>) -> String {
    scan_inputs.iter().copied().collect::<Vec<_>>().join(", ")
}

fn describe_scan_inputs(scan_inputs: &BTreeSet<&'static str>) -> String {
    scan_inputs
        .iter()
        .map(|scan_input| match *scan_input {
            YARA_INPUT_FILE_BYTES => "file bytes",
            YARA_INPUT_SCRIPT_TEXT => "decoded script content",
            _ => "scanned content",
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

#[derive(Debug, Clone)]
struct AggregatedYaraMatch {
    rule: YaraMatch,
    scan_inputs: BTreeSet<&'static str>,
}
