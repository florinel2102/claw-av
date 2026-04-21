// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{app::config::AppConfig, domain::RulesValidationReport, error::Result, infra::rules};
use tracing::debug;

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn validate_rules_with_config(config: &AppConfig) -> Result<RulesValidationReport> {
    debug!(rules_path = %config.rules.path.display(), "loading rules validation report");
    rules::validate_rules(&config.rules.path)
}
