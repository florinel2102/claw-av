// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, ScriptKind, Severity},
};

use super::{
    analysis::analyze_script_text,
    common::{
        ScriptPatternMatcher, ScriptSignalCategory, WSH_COMMON_DOWNLOAD_OBJECTS,
        WSH_COMMON_EXECUTION_OBJECTS, WSH_COMMON_OBJECTS, WSH_COMMON_WRITE_OBJECTS,
        WshAutomationRuleConfig, WshDownloadExecuteRuleConfig, detect_wsh_automation,
        detect_wsh_download_execute_chain, format_script_categories, with_common_script_evidence,
    },
};

pub(crate) struct SuspiciousJavaScriptDetector;

impl Detector for SuspiciousJavaScriptDetector {
    fn id(&self) -> &'static str {
        "script.javascript"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Script))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(ScriptKind::JavaScript) = context.script_kind else {
            return Ok(Vec::new());
        };
        let Some(script_text) = context.script_text else {
            return Ok(Vec::new());
        };

        // This detector is intentionally aimed at Windows-hosted JScript / WSH behavior,
        // not at generic browser-side JavaScript.
        let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
        let javascript = analysis
            .javascript
            .as_ref()
            .expect("javascript analysis should exist for JavaScript scripts");
        let source = &analysis.normalized_text;
        let literals = &javascript.folded_literals;
        let mut findings = Vec::new();

        if let Some(objects) = detect_wsh_automation(source, literals, JS_WSH_AUTOMATION_RULES) {
            let categories = [ScriptSignalCategory::Environment];
            let reason = format!(
                "The JavaScript references Windows Script Host / COM automation objects ({}), which are frequently used for filesystem, shell, or process control.",
                objects.join(", ")
            );
            findings.push(
                Finding::new(
                    "script_javascript_wsh_automation",
                    "JavaScript WSH automation objects",
                    Severity::Medium,
                    self.id(),
                    reason,
                    20,
                )
                .with_evidence(vec![with_common_script_evidence(
                    Evidence::heuristic(
                        "JavaScript references Windows Script Host or COM automation objects",
                    )
                    .with_detail("objects", objects.join(", ")),
                    &analysis,
                    Some(&categories),
                )]),
            );
        }

        if let Some(chain) = detect_download_execute(source, literals) {
            let reason = format!(
                "The JavaScript combines download indicators ({}) with file write indicators ({}) and execution primitives ({}) across script categories [{}], which matches a common staged downloader flow.",
                chain.download_indicators.join(", "),
                chain.write_indicators.join(", "),
                chain.execution_indicators.join(", "),
                format_script_categories(&chain.categories)
            );
            findings.push(
                Finding::new(
                    "script_javascript_download_execute",
                    "JavaScript download and execute chain",
                    Severity::High,
                    self.id(),
                    reason,
                    30,
                )
                .with_evidence(vec![
                    with_common_script_evidence(
                    Evidence::heuristic(
                        "JavaScript script combines network retrieval, file write, and execution primitives",
                    )
                    .with_detail("download_indicators", chain.download_indicators.join(", "))
                    .with_detail("write_indicators", chain.write_indicators.join(", "))
                    .with_detail("execution_indicators", chain.execution_indicators.join(", "))
                    ,
                        &analysis,
                        Some(&chain.categories),
                    ),
                ]),
            );
        }

        Ok(findings)
    }
}

fn detect_download_execute(
    source: &str,
    literals: &[String],
) -> Option<super::common::WshDownloadExecuteChainIndicators> {
    // Treat staged downloader logic as a three-part chain: retrieve content, persist it,
    // then transfer execution. Missing any one stage is not enough for this finding.
    detect_wsh_download_execute_chain(source, literals, JS_WSH_DOWNLOAD_EXECUTE_RULES)
}

const JS_WSH_AUTOMATION_RULES: WshAutomationRuleConfig = WshAutomationRuleConfig {
    object_indicators: WSH_COMMON_OBJECTS,
    activation_patterns: &[
        ScriptPatternMatcher::Contains("activexobject"),
        ScriptPatternMatcher::Token("createobject"),
        ScriptPatternMatcher::Token("getobject"),
    ],
};

const JS_DOWNLOAD_SUPPLEMENTAL_INDICATORS: &[(&str, &str)] = &[
    ("open(\"GET\")", "open(\"get\""),
    ("open(\"GET\")", "open('get'"),
    ("send()", "send("),
    ("ResponseBody", "responsebody"),
];

const JS_WRITE_SUPPLEMENTAL_INDICATORS: &[(&str, &str)] =
    &[("SaveToFile", "savetofile"), ("Write()", ".write(")];

const JS_EXECUTION_SUPPLEMENTAL_INDICATORS: &[(&str, &str)] = &[
    ("Run()", ".run("),
    ("Exec()", ".exec("),
    ("ShellExecute", "shellexecute"),
];

const JS_WSH_DOWNLOAD_EXECUTE_RULES: WshDownloadExecuteRuleConfig = WshDownloadExecuteRuleConfig {
    download_object_indicators: WSH_COMMON_DOWNLOAD_OBJECTS,
    write_object_indicators: WSH_COMMON_WRITE_OBJECTS,
    execution_object_indicators: WSH_COMMON_EXECUTION_OBJECTS,
    download_supplemental_indicators: JS_DOWNLOAD_SUPPLEMENTAL_INDICATORS,
    write_supplemental_indicators: JS_WRITE_SUPPLEMENTAL_INDICATORS,
    execution_supplemental_indicators: JS_EXECUTION_SUPPLEMENTAL_INDICATORS,
};
