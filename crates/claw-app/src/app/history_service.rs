// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_scanner::{api::AppConfig, domain::ScanTargetReport, error::Result};
use std::path::Path;

pub(crate) fn attach_history_comparison_with_config(
    report: &mut ScanTargetReport,
    config: &AppConfig,
) -> Result<()> {
    claw_store::api::attach_history_comparison(report, config)
}

pub(crate) fn record_scan_target_report_with_config(
    report: &ScanTargetReport,
    target_path: &Path,
    recursive: bool,
    config: &AppConfig,
) -> Result<()> {
    claw_store::api::record_scan_target_report(report, target_path, recursive, config)
}
