// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::{ClawError, Result, domain::ScanTargetReport};

pub(crate) fn render_json(report: &ScanTargetReport) -> Result<String> {
    serde_json::to_string_pretty(report).map_err(ClawError::Json)
}
