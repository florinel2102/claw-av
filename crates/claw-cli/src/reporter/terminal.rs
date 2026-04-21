// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::domain::{
    BatchScanReport, Finding, FindingSemanticRole, ScanIssueKind, ScanReport, ScanTargetReport,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReportVerbosity {
    Quiet,
    Normal,
    Verbose,
}

pub(crate) fn render_terminal(report: &ScanTargetReport, verbosity: ReportVerbosity) -> String {
    match report {
        ScanTargetReport::SingleFile(report) => render_single_file_terminal(report, verbosity),
        ScanTargetReport::Directory(report) => render_batch_terminal(report, verbosity),
    }
}

fn render_single_file_terminal(report: &ScanReport, verbosity: ReportVerbosity) -> String {
    if verbosity == ReportVerbosity::Quiet {
        return format!(
            "{}: {} (score {}, findings {})",
            report.file.path.display(),
            report.verdict,
            report.total_score,
            report.findings.len()
        );
    }

    let extension = report.file.extension.as_deref().unwrap_or("-");
    let mut output = String::from("Claw Scan Report\n");
    output.push_str("================\n");
    output.push_str("Target\n");
    output.push_str(&format!("  File:      {}\n", report.file.name));
    output.push_str(&format!("  Path:      {}\n", report.file.path.display()));
    output.push_str(&format!("  Extension: {extension}\n"));
    output.push_str(&format!("  Size:      {} bytes\n", report.file.size));
    output.push('\n');
    output.push_str("Analysis\n");
    output.push_str(&format!("  SHA-256:   {}\n", report.sha256));
    output.push_str(&format!("  Score:     {}\n", report.total_score));
    output.push_str(&format!("  Verdict:   {}\n", report.verdict));
    if let Some(weighted) = &report.weighted_decision {
        let weighted_label = if weighted.weighted_score == report.total_score
            && weighted.weighted_verdict == report.verdict
        {
            "primary"
        } else {
            "advisory"
        };
        output.push_str(&format!(
            "  Weighted:  {} (score {}) [{}]\n",
            weighted.weighted_verdict, weighted.weighted_score, weighted_label
        ));
    }
    if !report.yara_namespaces.is_empty() {
        output.push('\n');
        output.push_str("YARA Namespaces\n");
        for namespace in &report.yara_namespaces {
            output.push_str(&format!(
                "  - [{} matches | max +{}] {}\n",
                namespace.match_count, namespace.max_score, namespace.namespace
            ));
            if verbosity == ReportVerbosity::Verbose {
                if !namespace.rule_names.is_empty() {
                    output.push_str(&format!(
                        "    Rules:   {}\n",
                        namespace.rule_names.join(", ")
                    ));
                }
                if !namespace.scan_inputs.is_empty() {
                    output.push_str(&format!(
                        "    Inputs:  {}\n",
                        namespace.scan_inputs.join(", ")
                    ));
                }
            }
        }
    }
    if !report.engine_confidence.is_empty() {
        output.push('\n');
        output.push_str("Engine Confidence\n");
        for entry in &report.engine_confidence {
            output.push_str(&format!(
                "  - [{} | {} | {}] {}\n",
                entry.engine, entry.family, entry.confidence, entry.topic
            ));
            output.push_str(&format!("    Reason: {}\n", entry.reason));
            if verbosity == ReportVerbosity::Verbose && !entry.matched_findings.is_empty() {
                output.push_str(&format!(
                    "    Signals: {}\n",
                    entry.matched_findings.join(", ")
                ));
            }
        }
    }
    if !report.engine_contributions.is_empty() {
        output.push('\n');
        output.push_str("Engine Contributions\n");
        for entry in &report.engine_contributions {
            output.push_str(&format!(
                "  - [{}] findings={} total_score={} max_score={}\n",
                entry.engine, entry.finding_count, entry.total_score, entry.max_score
            ));
        }
    }
    if let Some(comparison) = &report.comparison {
        output.push('\n');
        output.push_str("History\n");
        output.push_str("  Seen before: yes\n");
        output.push_str(&format!(
            "  Previous:    {} (score {})\n",
            comparison.previous_verdict, comparison.previous_score
        ));
        if comparison.has_changes() {
            output.push_str(&format!(
                "  Score delta: {}\n",
                render_signed_delta(comparison.score_delta)
            ));
            if comparison.verdict_changed {
                output.push_str("  Verdict changed: yes\n");
            }
            if comparison.new_path_observation {
                output.push_str("  New path:    yes\n");
            }
            if !comparison.new_findings.is_empty() {
                output.push_str(&format!(
                    "  New findings: {}\n",
                    comparison.new_findings.join(", ")
                ));
            }
            if !comparison.resolved_findings.is_empty() {
                output.push_str(&format!(
                    "  Resolved:     {}\n",
                    comparison.resolved_findings.join(", ")
                ));
            }
        }
    }
    output.push('\n');

    if report.findings.is_empty() {
        output.push_str("Findings\n");
        output.push_str("  - none");
        return output.trim_end().to_owned();
    }

    output.push_str("Findings:\n");
    for finding in &report.findings {
        output.push_str(&format!(
            "  - [{} | +{}] {}\n",
            finding.severity, finding.score, finding.title
        ));
        if verbosity == ReportVerbosity::Verbose {
            output.push_str(&format!("    Id:       {}\n", finding.id));
        }
        output.push_str(&format!("    Engine:   {}\n", finding.attribution.engine));
        output.push_str(&format!("    Scope:    {}\n", finding.attribution.scope));
        if let Some(family) = finding.attribution.family {
            output.push_str(&format!("    Family:   {}\n", family));
        }
        output.push_str(&format!("    Detector: {}\n", finding.detector));
        output.push_str(&format!("    Reason: {}\n", finding.reason));
        for evidence in &finding.evidence {
            output.push_str(&format!(
                "    Evidence: {} | {}\n",
                evidence.kind, evidence.summary
            ));
            if verbosity == ReportVerbosity::Verbose {
                for detail in &evidence.details {
                    output.push_str(&format!("      {}: {}\n", detail.key, detail.value));
                }
            }
        }
    }

    output.trim_end().to_owned()
}

fn render_signed_delta(value: i64) -> String {
    if value >= 0 {
        format!("+{value}")
    } else {
        value.to_string()
    }
}

fn render_batch_terminal(report: &BatchScanReport, verbosity: ReportVerbosity) -> String {
    if verbosity == ReportVerbosity::Quiet {
        return format!(
            "{}: {} files, {} clean, {} low risk, {} suspicious, {} malicious, {} batch findings, {} skipped, {} errors",
            report.root_path.display(),
            report.summary.total_files,
            report.summary.clean,
            report.summary.low_risk,
            report.summary.suspicious,
            report.summary.malicious,
            report.summary.batch_findings,
            report.summary.skipped,
            report.summary.errors
        );
    }

    let mut output = String::from("Claw Batch Scan Report\n");
    output.push_str("======================\n");
    output.push_str("Target\n");
    output.push_str(&format!("  Root:      {}\n", report.root_path.display()));
    output.push_str(&format!(
        "  Recursive: {}\n",
        if report.recursive { "yes" } else { "no" }
    ));
    output.push('\n');
    output.push_str("Overview\n");
    output.push_str(&format!(
        "  Processed entries:   {}\n",
        report.summary.processed_entries
    ));
    output.push_str(&format!(
        "  Scanned files:       {}\n",
        report.summary.total_files
    ));
    output.push_str(&format!(
        "  Files with findings: {}\n",
        report.summary.files_with_findings
    ));
    output.push_str(&format!(
        "  Batch findings:      {}\n",
        report.summary.batch_findings
    ));
    output.push_str(&format!(
        "  Aggregate score:     {}\n",
        report.summary.total_score
    ));
    output.push_str(&format!(
        "  Highest score:       {}\n",
        report.summary.highest_score
    ));
    output.push_str(&format!(
        "  Skipped:             {}\n",
        report.summary.skipped
    ));
    output.push_str(&format!(
        "  Errors:              {}\n",
        report.summary.errors
    ));
    output.push('\n');
    output.push_str("Risk Breakdown\n");
    output.push_str(&format!("  Clean:      {}\n", report.summary.clean));
    output.push_str(&format!("  Low risk:   {}\n", report.summary.low_risk));
    output.push_str(&format!("  Suspicious: {}\n", report.summary.suspicious));
    output.push_str(&format!("  Malicious:  {}\n", report.summary.malicious));
    output.push('\n');
    render_batch_finding_sections(&mut output, report, verbosity);

    output.push('\n');
    output.push_str("Top Risky Files\n");

    let risky_files = risky_file_reports(report);
    if risky_files.is_empty() {
        output.push_str("  - none\n");
    } else {
        for file_report in risky_files.into_iter().take(5) {
            output.push_str(&format!(
                "  - [{} | score {} | findings {}] {}\n",
                file_report.verdict,
                file_report.total_score,
                file_report.findings.len(),
                file_report.file.path.display()
            ));
        }
    }

    output.push('\n');
    output.push_str("Scan Issues\n");
    if report.issues.is_empty() {
        output.push_str("  - none");
    } else {
        for issue in &report.issues {
            let label = match issue.kind {
                ScanIssueKind::Error => "ERROR",
                ScanIssueKind::Skipped => "SKIPPED",
            };
            output.push_str(&format!(
                "  - [{label}] {}: {}\n",
                issue.path.display(),
                issue.message
            ));
        }
    }

    if verbosity == ReportVerbosity::Verbose {
        output.push('\n');
        output.push_str("All Scanned Files\n");
        if report.files.is_empty() {
            output.push_str("  - none");
        } else {
            for file_report in &report.files {
                output.push_str(&format!(
                    "  - [{} | score {} | findings {}] {}\n",
                    file_report.verdict,
                    file_report.total_score,
                    file_report.findings.len(),
                    file_report.file.path.display()
                ));
            }
        }
    }

    output.trim_end().to_owned()
}

fn risky_file_reports(report: &BatchScanReport) -> Vec<&ScanReport> {
    let mut risky: Vec<&ScanReport> = report
        .files
        .iter()
        .filter(|file_report| !file_report.findings.is_empty())
        .collect();
    risky.sort_by(|left, right| {
        right
            .total_score
            .cmp(&left.total_score)
            .then_with(|| right.findings.len().cmp(&left.findings.len()))
            .then_with(|| left.file.path.cmp(&right.file.path))
    });
    risky
}

fn render_batch_finding_sections(
    output: &mut String,
    report: &BatchScanReport,
    verbosity: ReportVerbosity,
) {
    let container_security =
        batch_findings_by_role(report, Some(FindingSemanticRole::SecuritySignal));
    let analysis_obstacles =
        batch_findings_by_role(report, Some(FindingSemanticRole::AnalysisObstacle));
    let coverage_notes = batch_findings_by_role(report, Some(FindingSemanticRole::CoverageNote));
    let other_container = batch_findings_by_role(report, None);

    render_finding_section(
        output,
        "Container Security Findings",
        &container_security,
        verbosity,
    );
    render_finding_section(output, "Analysis Obstacles", &analysis_obstacles, verbosity);
    render_finding_section(output, "Coverage Notes", &coverage_notes, verbosity);
    render_finding_section(
        output,
        "Other Container Findings",
        &other_container,
        verbosity,
    );
}

fn batch_findings_by_role(
    report: &BatchScanReport,
    semantic_role: Option<FindingSemanticRole>,
) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|finding| finding.semantic_role == semantic_role)
        .collect()
}

fn render_finding_section(
    output: &mut String,
    title: &str,
    findings: &[&Finding],
    verbosity: ReportVerbosity,
) {
    output.push_str(title);
    output.push('\n');

    if findings.is_empty() {
        output.push_str("  - none\n");
        return;
    }

    for finding in findings {
        render_finding(output, finding, verbosity);
    }
}

fn render_finding(output: &mut String, finding: &Finding, verbosity: ReportVerbosity) {
    output.push_str(&format!(
        "  - [{} | +{}] {}\n",
        finding.severity, finding.score, finding.title
    ));
    if verbosity == ReportVerbosity::Verbose {
        output.push_str(&format!("    Id:       {}\n", finding.id));
    }
    output.push_str(&format!("    Engine:   {}\n", finding.attribution.engine));
    output.push_str(&format!("    Scope:    {}\n", finding.attribution.scope));
    if let Some(family) = finding.attribution.family {
        output.push_str(&format!("    Family:   {}\n", family));
    }
    if let Some(semantic_role) = finding.semantic_role {
        output.push_str(&format!(
            "    Role:     {}\n",
            semantic_role_label(semantic_role)
        ));
    }
    output.push_str(&format!("    Detector: {}\n", finding.detector));
    output.push_str(&format!("    Reason: {}\n", finding.reason));
    for evidence in &finding.evidence {
        output.push_str(&format!(
            "    Evidence: {} | {}\n",
            evidence.kind, evidence.summary
        ));
        if verbosity == ReportVerbosity::Verbose {
            for detail in &evidence.details {
                output.push_str(&format!("      {}: {}\n", detail.key, detail.value));
            }
        }
    }
}

fn semantic_role_label(semantic_role: FindingSemanticRole) -> &'static str {
    match semantic_role {
        FindingSemanticRole::SecuritySignal => "security_signal",
        FindingSemanticRole::AnalysisObstacle => "analysis_obstacle",
        FindingSemanticRole::CoverageNote => "coverage_note",
    }
}
