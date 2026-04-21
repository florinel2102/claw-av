// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, ScriptKind, Severity},
};

use super::common::contains_token;

pub(crate) struct SuspiciousShellDetector;

impl Detector for SuspiciousShellDetector {
    fn id(&self) -> &'static str {
        "script.shell"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Script))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(ScriptKind::Shell) = context.script_kind else {
            return Ok(Vec::new());
        };
        let Some(script_text) = context.script_text else {
            return Ok(Vec::new());
        };

        let normalized = script_text.to_ascii_lowercase();
        let mut findings = Vec::new();

        if let Some((download_indicators, execution_indicators)) =
            detect_remote_pipe_execute(&normalized)
        {
            let reason = format!(
                "The shell script combines remote retrieval indicators ({}) with direct pipe-to-shell execution primitives ({}), which matches a common bootstrap/download-and-run pattern.",
                download_indicators.join(", "),
                execution_indicators.join(", ")
            );
            findings.push(
                Finding::new(
                    "script_shell_remote_pipe_execute",
                    "Shell remote pipe-to-shell execution",
                    Severity::High,
                    self.id(),
                    reason,
                    30,
                )
                .with_evidence(vec![
                    Evidence::heuristic(
                        "Shell script downloads remote content and transfers it directly into a shell interpreter",
                    )
                    .with_detail("download_indicators", download_indicators.join(", "))
                    .with_detail("execution_indicators", execution_indicators.join(", ")),
                ]),
            );
        }

        if let Some((download_indicators, staging_indicators, permission_indicators)) =
            detect_temp_executable_drop(&normalized)
        {
            let reason = format!(
                "The shell script stages remotely retrieved content ({}) into a temporary location ({}) and marks it executable ({}), which matches a common shell dropper pattern.",
                download_indicators.join(", "),
                staging_indicators.join(", "),
                permission_indicators.join(", ")
            );
            findings.push(
                Finding::new(
                    "script_shell_temp_executable_drop",
                    "Shell drops executable payload to temp",
                    Severity::Medium,
                    self.id(),
                    reason,
                    20,
                )
                .with_evidence(vec![
                    Evidence::heuristic(
                        "Shell script stages remote content into a temporary path and marks it executable",
                    )
                    .with_detail("download_indicators", download_indicators.join(", "))
                    .with_detail("staging_indicators", staging_indicators.join(", "))
                    .with_detail("permission_indicators", permission_indicators.join(", ")),
                ]),
            );
        }

        Ok(findings)
    }
}

fn detect_remote_pipe_execute(normalized: &str) -> Option<(Vec<&'static str>, Vec<&'static str>)> {
    // Treat this as a two-part chain: remote download tooling plus immediate handoff into
    // an interpreter. A plain curl/wget healthcheck should not produce this finding.
    let download_indicators = collect_download_indicators(normalized);
    let execution_indicators = collect_substring_indicators(
        normalized,
        &[
            ("| sh", "| sh"),
            ("| bash", "| bash"),
            ("| /bin/sh", "| /bin/sh"),
            ("| /bin/bash", "| /bin/bash"),
        ],
    );

    if download_indicators.is_empty() || execution_indicators.is_empty() {
        return None;
    }

    Some((download_indicators, execution_indicators))
}

fn detect_temp_executable_drop(
    normalized: &str,
) -> Option<(Vec<&'static str>, Vec<&'static str>, Vec<&'static str>)> {
    let download_indicators = collect_download_indicators(normalized);
    let staging_indicators = collect_substring_indicators(
        normalized,
        &[
            ("mktemp", "mktemp"),
            ("/tmp/", "/tmp/"),
            ("/var/tmp/", "/var/tmp/"),
        ],
    );
    let permission_indicators = collect_substring_indicators(
        normalized,
        &[
            ("chmod +x", "chmod +x"),
            ("install -m 755", "install -m 755"),
            ("install -m755", "install -m755"),
        ],
    );

    if download_indicators.is_empty()
        || staging_indicators.is_empty()
        || permission_indicators.is_empty()
    {
        return None;
    }

    Some((
        download_indicators,
        staging_indicators,
        permission_indicators,
    ))
}

fn collect_download_indicators(normalized: &str) -> Vec<&'static str> {
    let mut indicators = Vec::new();

    if contains_token(normalized, "curl") {
        indicators.push("curl");
    }
    if contains_token(normalized, "wget") || normalized.contains("busybox wget") {
        indicators.push("wget");
    }
    if normalized.contains("http://") || normalized.contains("https://") {
        indicators.push("remote URL");
    }

    indicators
}

fn collect_substring_indicators(
    normalized: &str,
    indicators: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    indicators
        .iter()
        .filter_map(|(label, pattern)| normalized.contains(pattern).then_some(*label))
        .collect()
}
