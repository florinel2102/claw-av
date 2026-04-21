// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::{canonical_path, fixture_path, quarantine_env_lock, workspace_root};
use crate::{api, app::signature_service};
use std::fs;
use tempfile::tempdir;

fn test_config() -> api::AppConfig {
    let mut config = api::AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    config
}

fn load_active_signature_database(config: &api::AppConfig) -> Option<api::IocDatabase> {
    signature_service::load_active_signature_database_with_config(config)
        .expect("load active signature database")
}

#[test]
fn imports_and_loads_signature_database_through_store() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let mut config = test_config();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let imported =
        api::import_signature_database(&ioc_path, &config).expect("import signature database");
    let loaded = api::load_signature_database(&ioc_path, &config).expect("load signature database");

    assert_eq!(imported.source_path, loaded.source_path());
    assert_eq!(imported.imported_sha256_count, 1);
    assert_eq!(imported.replaced_sha256_count, 0);
    assert_eq!(loaded.sha256_signatures().len(), 1);
    assert!(
        loaded.contains_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
    );

    let report = api::scan_target_without_history(&sample_path, false, Some(&loaded), &config)
        .expect("scan report");

    let api::ScanTargetReport::SingleFile(report) = report else {
        panic!("expected single-file report");
    };

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "ioc_sha256_match");
}

#[test]
fn reimporting_signature_database_reports_replaced_entry_count() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let mut config = test_config();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let first = api::import_signature_database(&ioc_path, &config).expect("first import");
    let second = api::import_signature_database(&ioc_path, &config).expect("second import");

    assert_eq!(first.imported_sha256_count, 1);
    assert_eq!(first.replaced_sha256_count, 0);
    assert_eq!(second.imported_sha256_count, 1);
    assert_eq!(second.replaced_sha256_count, 1);
}

#[test]
fn resolves_signature_database_from_store_after_initial_import() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let ioc_path = temp_dir.path().join("dynamic_iocs.txt");
    let mut config = test_config();

    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    fs::write(
        &ioc_path,
        "EDEAAFF3F1774AD2888673770C6D64097E391BC362D7D6FB34982DDF0EFD18CB\n",
    )
    .expect("write initial IOC file");

    let first = api::resolve_signature_database(&ioc_path, &config)
        .expect("resolve signature database on first use");

    assert_eq!(first.sha256_signatures().len(), 1);
    assert!(
        first.contains_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
    );

    fs::write(&ioc_path, "not-a-valid-sha256\n").expect("overwrite IOC file with invalid data");

    let second = api::resolve_signature_database(&ioc_path, &config)
        .expect("resolve signature database from store");

    assert_eq!(second.sha256_signatures().len(), 1);
    assert!(
        second.contains_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
    );
}

#[test]
fn scan_uses_stored_signatures_by_default() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let mut config = test_config();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    api::import_signature_database(&ioc_path, &config).expect("import signature database");

    let report =
        api::scan_target_without_history(&sample_path, false, None, &config).expect("scan report");

    let api::ScanTargetReport::SingleFile(report) = report else {
        panic!("expected single-file report");
    };

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "ioc_sha256_match");
    assert!(
        report.findings[0]
            .reason
            .contains("tests/fixtures/iocs/known_bad_sha256.txt")
    );
}

#[test]
fn active_signature_cache_is_invalidated_after_import() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let first_ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let second_ioc_path = temp_dir.path().join("second_iocs.txt");
    let mut config = test_config();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    fs::write(
        &second_ioc_path,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .expect("write second IOC file");

    api::import_signature_database(&first_ioc_path, &config).expect("import first signature db");
    let first = load_active_signature_database(&config).expect("cached active database");
    assert_eq!(first.sha256_signatures().len(), 1);

    api::import_signature_database(&second_ioc_path, &config).expect("import second signature db");
    let second = load_active_signature_database(&config).expect("refreshed active database");

    assert_eq!(second.sha256_signatures().len(), 2);
    assert!(
        second.contains_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
    );
    assert!(
        second.contains_sha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
}

#[test]
fn active_signature_cache_refreshes_after_external_store_update() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let first_ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let second_ioc_path = temp_dir.path().join("external_iocs.txt");
    let mut config = test_config();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    fs::write(
        &second_ioc_path,
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n",
    )
    .expect("write second IOC file");

    api::import_signature_database(&first_ioc_path, &config).expect("import first signature db");

    let first = load_active_signature_database(&config).expect("initial active database");
    assert_eq!(first.sha256_signatures().len(), 1);

    let source_path = canonical_path(&second_ioc_path).display().to_string();
    claw_store::api::replace_sha256_signatures(
        &source_path,
        &[claw_store::api::StoredSha256Signature {
            source_path: source_path.clone(),
            sha256: String::from(
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            ),
            source_line: 1,
        }],
        &config,
    )
    .expect("replace signatures directly in store");

    let second = load_active_signature_database(&config).expect("reloaded active database");
    assert_eq!(second.sha256_signatures().len(), 2);
    assert!(
        second.contains_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
    );
    assert!(
        second.contains_sha256("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
    );
}
