// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    domain::{RulesValidationIssue, RulesValidationLevel, RulesValidationReport},
};
use claw_yara::domain as parsed;
use std::path::Path;

pub(crate) fn validate_rules(path: &Path) -> Result<RulesValidationReport> {
    claw_yara::rules::validate_rules(path)
        .map(map_rules_validation_report)
        .map_err(super::error_map::map_yara_error)
}

fn map_rules_validation_level(value: parsed::RulesValidationLevel) -> RulesValidationLevel {
    match value {
        parsed::RulesValidationLevel::Warning => RulesValidationLevel::Warning,
        parsed::RulesValidationLevel::Error => RulesValidationLevel::Error,
    }
}

fn map_rules_validation_issue(value: parsed::RulesValidationIssue) -> RulesValidationIssue {
    RulesValidationIssue {
        level: map_rules_validation_level(value.level),
        path: value.path,
        message: value.message,
    }
}

fn map_rules_validation_report(value: parsed::RulesValidationReport) -> RulesValidationReport {
    RulesValidationReport {
        root_path: value.root_path,
        files_checked: value.files_checked,
        rules_found: value.rules_found,
        namespaces: value.namespaces,
        issues: value
            .issues
            .into_iter()
            .map(map_rules_validation_issue)
            .collect(),
    }
}
