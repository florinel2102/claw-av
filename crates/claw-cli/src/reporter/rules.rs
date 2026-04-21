// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::domain::{RulesValidationLevel, RulesValidationReport};

pub(crate) fn render_rules_validation(report: &RulesValidationReport) -> String {
    let status = match report.has_errors() {
        true => "INVALID",
        false => "VALID",
    };

    let namespaces = match report.namespaces.is_empty() {
        true => "none",
        false => &report.namespaces.join(", "),
    };

    let mut output = String::from("Claw Rules Validation\n");
    output.push_str("=====================\n");
    output.push_str(&format!("Status:      {status}\n"));
    output.push_str(&format!("Rules root:  {}\n", report.root_path));
    output.push_str(&format!("Files:       {}\n", report.files_checked));
    output.push_str(&format!("Rules:       {}\n", report.rules_found));
    output.push_str(&format!("Namespaces:  {namespaces}\n"));
    output.push_str(&format!("Warnings:    {}\n", report.warning_count()));
    output.push_str(&format!("Errors:      {}\n", report.error_count()));

    if report.issues.is_empty() {
        output.push_str("Issues:      none");
        return output;
    }

    output.push_str("Issues:\n");

    for issue in &report.issues {
        let label = match issue.level {
            RulesValidationLevel::Warning => "WARNING",
            RulesValidationLevel::Error => "ERROR",
        };
        output.push_str(&format!(
            "- [{label}] {}\n  {}\n",
            issue.path, issue.message
        ));
    }

    output.trim_end().to_owned()
}
