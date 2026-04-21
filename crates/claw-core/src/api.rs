// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::infra::config;
use std::path::Path;

pub use crate::app::config::AppConfig;
pub use crate::app::config::SuspiciousImportRule;
pub use crate::app::scan_profile::{ScanProfile, apply_scan_profile};

pub fn load_app_config(path: Option<&Path>) -> crate::Result<AppConfig> {
    config::load_app_config(path)
}

pub fn save_app_config(path: &Path, config: &AppConfig) -> crate::Result<()> {
    config::save_config_to_path(path, config)
}
