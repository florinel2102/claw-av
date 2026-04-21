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
        ScriptSignalCategory, collect_contains_labels, collect_present_script_categories,
        collect_token_labels, contains_token, format_script_categories,
        primary_script_category_overlap, with_common_script_evidence,
    },
};

pub(crate) struct SuspiciousPowerShellDetector;

impl Detector for SuspiciousPowerShellDetector {
    fn id(&self) -> &'static str {
        "script.powershell"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Script))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(ScriptKind::PowerShell) = context.script_kind else {
            return Ok(Vec::new());
        };
        let Some(script_text) = context.script_text else {
            return Ok(Vec::new());
        };

        let analysis = analyze_script_text(ScriptKind::PowerShell, script_text);
        let source = &analysis.normalized_text;
        let mut findings = Vec::new();

        if let Some(matched_switch) = detect_encoded_command(source) {
            let categories = [ScriptSignalCategory::Execution];
            let reason = format!(
                "The script references a nested PowerShell invocation with the {} switch, which is commonly used to hide second-stage commands.",
                matched_switch
            );

            findings.push(
                Finding::new(
                    "script_powershell_encoded_command",
                    "Encoded PowerShell invocation",
                    Severity::High,
                    self.id(),
                    reason,
                    30,
                )
                .with_evidence(vec![with_common_script_evidence(
                    Evidence::heuristic(
                        "Nested PowerShell invocation uses an encoded command switch",
                    )
                    .with_detail("switch", matched_switch)
                    .with_detail("invoker", "powershell"),
                    &analysis,
                    Some(&categories),
                )]),
            );
        }

        if let Some((download_indicators, execution_indicators, categories)) =
            detect_download_and_execute(source)
        {
            let reason = format!(
                "The script combines download functionality ({}) with execution primitives ({}) across script categories [{}], which matches a common download-and-execute pattern.",
                download_indicators.join(", "),
                execution_indicators.join(", "),
                format_script_categories(&categories)
            );
            findings.push(
                Finding::new(
                    "script_powershell_download_execute",
                    "PowerShell download cradle",
                    Severity::High,
                    self.id(),
                    reason,
                    30,
                )
                .with_evidence(vec![with_common_script_evidence(
                    Evidence::heuristic(
                        "PowerShell script combines remote retrieval with execution",
                    )
                    .with_detail("download_indicators", download_indicators.join(", "))
                    .with_detail("execution_indicators", execution_indicators.join(", ")),
                    &analysis,
                    Some(&categories),
                )]),
            );
        }

        if let Some(lolbins) = detect_lolbins(source) {
            let categories = [ScriptSignalCategory::Execution];
            let reason = format!(
                "The script references Windows LOLBins ({}), which are frequently abused to proxy execution, downloads, or scriptlet loading.",
                lolbins.join(", ")
            );
            findings.push(
                Finding::new(
                    "script_powershell_lolbins",
                    "PowerShell launches LOLBins",
                    Severity::Medium,
                    self.id(),
                    reason,
                    20,
                )
                .with_evidence(vec![with_common_script_evidence(
                    Evidence::heuristic("PowerShell script references one or more Windows LOLBins")
                        .with_detail("lolbins", lolbins.join(", ")),
                    &analysis,
                    Some(&categories),
                )]),
            );
        }

        if let Some(blob_length) = detect_base64_blob(&analysis) {
            let categories = [ScriptSignalCategory::Obfuscation];
            let reason = format!(
                "The script contains a Base64-looking blob that is {} characters long, which can indicate an embedded or staged payload.",
                blob_length
            );
            findings.push(
                Finding::new(
                    "script_powershell_base64_blob",
                    "Embedded Base64 blob in PowerShell",
                    Severity::Medium,
                    self.id(),
                    reason,
                    15,
                )
                .with_evidence(vec![with_common_script_evidence(
                    Evidence::heuristic("Detected a long Base64-like token inside the script")
                        .with_detail("blob_length", blob_length.to_string()),
                    &analysis,
                    Some(&categories),
                )]),
            );
        }

        if let Some(markers) = detect_obfuscation_markers(source, script_text) {
            let categories = [ScriptSignalCategory::Obfuscation];
            let reason = format!(
                "The script shows multiple PowerShell obfuscation markers: {}.",
                markers.join(", ")
            );
            findings.push(
                Finding::new(
                    "script_powershell_obfuscation",
                    "PowerShell obfuscation markers",
                    Severity::Medium,
                    self.id(),
                    reason,
                    20,
                )
                .with_evidence(vec![with_common_script_evidence(
                    Evidence::heuristic("PowerShell script contains multiple obfuscation markers")
                        .with_detail("markers", markers.join(", ")),
                    &analysis,
                    Some(&categories),
                )]),
            );
        }

        Ok(findings)
    }
}

fn detect_encoded_command(normalized: &str) -> Option<&'static str> {
    if !normalized.contains("powershell") {
        return None;
    }

    ["-encodedcommand", "-enc", "-e"]
        .into_iter()
        .find(|switch| contains_token(normalized, switch))
}

fn detect_download_and_execute(
    normalized: &str,
) -> Option<(
    Vec<&'static str>,
    Vec<&'static str>,
    Vec<ScriptSignalCategory>,
)> {
    let download_indicators = collect_contains_labels(
        normalized,
        &[
            ("DownloadString", "downloadstring"),
            ("DownloadFile", "downloadfile"),
            ("Invoke-WebRequest", "invoke-webrequest"),
            ("Start-BitsTransfer", "start-bitstransfer"),
            ("New-Object Net.WebClient", "new-object net.webclient"),
            (
                "New-Object System.Net.WebClient",
                "new-object system.net.webclient",
            ),
        ],
    );
    let execution_indicators = collect_token_labels(
        normalized,
        &[("Invoke-Expression", "invoke-expression"), ("IEX", "iex")],
    );
    let categories = collect_present_script_categories(&[
        (
            !download_indicators.is_empty(),
            ScriptSignalCategory::Download,
        ),
        (
            !execution_indicators.is_empty(),
            ScriptSignalCategory::Execution,
        ),
    ]);

    if primary_script_category_overlap(&categories) < 2 {
        return None;
    }

    Some((download_indicators, execution_indicators, categories))
}

fn detect_lolbins(normalized: &str) -> Option<Vec<&'static str>> {
    let lolbins = collect_token_labels(
        normalized,
        &[
            ("rundll32", "rundll32"),
            ("regsvr32", "regsvr32"),
            ("mshta", "mshta"),
            ("certutil", "certutil"),
            ("bitsadmin", "bitsadmin"),
            ("wmic", "wmic"),
            ("msiexec", "msiexec"),
        ],
    );

    if lolbins.is_empty() {
        return None;
    }

    Some(lolbins)
}

fn detect_base64_blob(analysis: &super::analysis::ScriptAnalysis) -> Option<usize> {
    analysis.longest_base64_blob_len
}

fn detect_obfuscation_markers(normalized: &str, script_text: &str) -> Option<Vec<&'static str>> {
    let mut markers = Vec::new();

    if script_text.matches('`').count() >= 3 {
        markers.push("multiple backtick escapes");
    }
    if normalized.contains("[char]") {
        markers.push("[char] casts");
    }
    if contains_token(normalized, "-join") {
        markers.push("-join string assembly");
    }
    if contains_token(normalized, "-bxor") {
        markers.push("-bxor operations");
    }
    if normalized.contains("frombase64string") {
        markers.push("FromBase64String usage");
    }

    if markers.len() < 2 {
        return None;
    }

    Some(markers)
}
