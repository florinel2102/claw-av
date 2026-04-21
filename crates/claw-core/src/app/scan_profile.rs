// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::app::config::AppConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanProfile {
    Balanced,
    Strict,
    Paranoid,
}

pub fn apply_scan_profile(config: &mut AppConfig, profile: ScanProfile) {
    let defaults = AppConfig::default();
    config.scan.profile = Some(profile);
    config.yara.enabled = true;

    match profile {
        ScanProfile::Balanced => {
            config.scan.archive_recursion_depth = defaults.scan.archive_recursion_depth;
            config.scan.archive_entry_limit = defaults.scan.archive_entry_limit;
            config.scan.archive_total_unpacked_mb = defaults.scan.archive_total_unpacked_mb;
            config.detectors.pe.high_entropy_threshold =
                defaults.detectors.pe.high_entropy_threshold;
            config.detectors.pe.min_entropy_section_size =
                defaults.detectors.pe.min_entropy_section_size;
        }
        ScanProfile::Strict => {
            config.scan.archive_recursion_depth = 2;
            config.scan.archive_entry_limit = 1024;
            config.scan.archive_total_unpacked_mb = 128;
            config.detectors.pe.high_entropy_threshold = 7.0;
            config.detectors.pe.min_entropy_section_size = 192;
        }
        ScanProfile::Paranoid => {
            config.scan.archive_recursion_depth = 3;
            config.scan.archive_entry_limit = 2048;
            config.scan.archive_total_unpacked_mb = 256;
            config.detectors.pe.high_entropy_threshold = 6.8;
            config.detectors.pe.min_entropy_section_size = 128;
        }
    }
}
