// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::{
        config::AppConfig,
        scan_profile::{ScanProfile, apply_scan_profile},
    },
    detectors::heuristic_detector_ids_for_target,
    domain::AnalysisTargetKind,
};

#[test]
fn keeps_deterministic_detector_order_for_script_targets() {
    let config = AppConfig::default();

    let detector_ids = heuristic_detector_ids_for_target(AnalysisTargetKind::Script, &config);

    assert_eq!(
        detector_ids,
        vec![
            "empty.file",
            "ioc.sha256_match",
            "script.file_type",
            "script.javascript",
            "script.nodejs",
            "script.obfuscation",
            "script.powershell",
            "script.shell",
            "script.vbscript",
        ]
    );
}

#[test]
fn applies_profile_specific_detector_enable_disable_overrides() {
    let mut config = AppConfig::default();
    config.detectors.profile_overrides.strict.disabled = vec![String::from("script.nodejs")];
    config.detectors.profile_overrides.paranoid.enabled = vec![String::from("script.nodejs")];
    apply_scan_profile(&mut config, ScanProfile::Strict);

    let strict_ids = heuristic_detector_ids_for_target(AnalysisTargetKind::Script, &config);
    assert!(!strict_ids.contains(&"script.nodejs"));

    apply_scan_profile(&mut config, ScanProfile::Paranoid);

    let paranoid_ids = heuristic_detector_ids_for_target(AnalysisTargetKind::Script, &config);
    assert!(paranoid_ids.contains(&"script.nodejs"));
}

#[test]
fn applies_global_detector_enable_disable_overrides() {
    let mut config = AppConfig::default();
    config.detectors.flags.disabled = vec![String::from("ioc.sha256_match")];

    let detector_ids =
        heuristic_detector_ids_for_target(AnalysisTargetKind::PortableExecutable, &config);

    assert!(!detector_ids.contains(&"ioc.sha256_match"));
    assert!(detector_ids.contains(&"empty.file"));
}
