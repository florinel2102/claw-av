// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::{api, domain::ScanTargetReport};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::tempdir;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}

fn fixture_path(relative: &str) -> PathBuf {
    workspace_root().join("tests/fixtures").join(relative)
}

fn test_config(root: &Path) -> api::AppConfig {
    let mut config = api::AppConfig::default();
    config.yara.enabled = false;
    config.rules.path = workspace_root().join("rules");
    config.history.path = root.join("history");
    config.quarantine.path = root.join("quarantine");
    config.daemon.runtime_dir = root.join("run");
    config
}

#[test]
fn app_api_scans_single_file_and_directory_contract() {
    let temp_dir = tempdir().expect("temporary directory");
    let root = temp_dir.path();
    let sample_dir = root.join("samples");
    fs::create_dir_all(&sample_dir).expect("create sample dir");

    let safe_file = sample_dir.join("hello.txt");
    let second_file = sample_dir.join("abc.bin");
    fs::copy(fixture_path("safe/hello.txt"), &safe_file).expect("copy hello fixture");
    fs::copy(fixture_path("safe/abc.bin"), &second_file).expect("copy abc fixture");

    let config = test_config(root);

    let single = api::scan_target(&safe_file, false, None, &config).expect("single file scan");
    match single {
        ScanTargetReport::SingleFile(report) => {
            assert_eq!(
                fs::canonicalize(&report.file.path).expect("canonical scanned path"),
                fs::canonicalize(&safe_file).expect("canonical fixture path")
            );
        }
        other => panic!("expected single-file report, got {other:?}"),
    }

    let batch = api::scan_target(&sample_dir, false, None, &config).expect("directory scan");
    match batch {
        ScanTargetReport::Directory(report) => {
            assert_eq!(report.summary.total_files, 2);
            assert_eq!(report.files.len(), 2);
        }
        other => panic!("expected directory report, got {other:?}"),
    }
}

#[test]
fn app_api_attaches_history_comparison_on_repeat_scan() {
    let temp_dir = tempdir().expect("temporary directory");
    let root = temp_dir.path();
    let sample_path = fixture_path("safe/hello.txt");
    let config = test_config(root);

    let first = api::scan_target(&sample_path, false, None, &config).expect("first scan");
    let second = api::scan_target(&sample_path, false, None, &config).expect("second scan");

    let first = match first {
        ScanTargetReport::SingleFile(report) => report,
        other => panic!("expected single-file report, got {other:?}"),
    };
    let second = match second {
        ScanTargetReport::SingleFile(report) => report,
        other => panic!("expected single-file report, got {other:?}"),
    };

    assert!(first.comparison.is_none());
    let comparison = second
        .comparison
        .as_ref()
        .expect("second scan should include history comparison");
    assert_eq!(comparison.previous_score, first.total_score);
    assert_eq!(comparison.previous_verdict, first.verdict);
}

#[test]
fn app_api_quarantine_list_and_restore_contract() {
    let temp_dir = tempdir().expect("temporary directory");
    let root = temp_dir.path();
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let restore_dir = root.join("restore");
    fs::create_dir_all(&restore_dir).expect("create restore directory");

    let config = test_config(root);
    let ioc_database = api::load_ioc_database(&ioc_path).expect("load IOC database");

    let report =
        api::scan_target_without_history(&sample_path, false, Some(&ioc_database), &config)
            .expect("scan target without history");
    let stored = api::quarantine_scan_target_report(&report, &config).expect("quarantine report");
    assert_eq!(stored.len(), 1);

    let listed = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].artifact_id, stored[0].artifact_id);

    let restored_path =
        api::restore_quarantine_entry(&stored[0].artifact_id, Some(&restore_dir), &config)
            .expect("restore quarantine entry");
    assert!(restored_path.is_file());
    assert_eq!(
        fs::read(&restored_path).expect("restored bytes"),
        fs::read(&sample_path).expect("source bytes")
    );
}
