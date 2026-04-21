// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    api::{self, AppConfig, StoredSha256Signature},
    sqlite::repos::signature_repo::SqliteSignatureRepository,
};
use tempfile::tempdir;

#[test]
fn persists_and_loads_sha256_signatures_from_sqlite_repository() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let mut repository = SqliteSignatureRepository::open(&config).expect("open signature repo");
    repository
        .replace_sha256_signatures(
            "/tmp/known_bad_sha256.txt",
            &[
                StoredSha256Signature {
                    source_path: String::from("/tmp/known_bad_sha256.txt"),
                    sha256: String::from(
                        "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb",
                    ),
                    source_line: 2,
                },
                StoredSha256Signature {
                    source_path: String::from("/tmp/known_bad_sha256.txt"),
                    sha256: String::from(
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ),
                    source_line: 5,
                },
            ],
        )
        .expect("store signatures");

    let records = repository
        .load_sha256_signatures("/tmp/known_bad_sha256.txt")
        .expect("load signatures");

    assert_eq!(records.len(), 2);
    assert_eq!(records[0].source_line, 2);
    assert_eq!(
        records[0].sha256,
        "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
    );
    assert_eq!(records[1].source_line, 5);
}

#[test]
fn replace_sha256_signatures_overwrites_existing_source_entries() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let mut repository = SqliteSignatureRepository::open(&config).expect("open signature repo");
    repository
        .replace_sha256_signatures(
            "/tmp/source.txt",
            &[StoredSha256Signature {
                source_path: String::from("/tmp/source.txt"),
                sha256: String::from(
                    "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb",
                ),
                source_line: 2,
            }],
        )
        .expect("store initial signatures");
    repository
        .replace_sha256_signatures(
            "/tmp/source.txt",
            &[StoredSha256Signature {
                source_path: String::from("/tmp/source.txt"),
                sha256: String::from(
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                source_line: 9,
            }],
        )
        .expect("replace signatures");

    let records = repository
        .load_sha256_signatures("/tmp/source.txt")
        .expect("load signatures");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].source_line, 9);
    assert_eq!(
        records[0].sha256,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
}

#[test]
fn exposes_signature_storage_through_store_api() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    api::replace_sha256_signatures(
        "/tmp/source.txt",
        &[StoredSha256Signature {
            source_path: String::from("/tmp/source.txt"),
            sha256: String::from(
                "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb",
            ),
            source_line: 2,
        }],
        &config,
    )
    .expect("store signatures via api");

    let records =
        api::load_sha256_signatures("/tmp/source.txt", &config).expect("load signatures via api");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].source_path, "/tmp/source.txt");
    assert_eq!(records[0].source_line, 2);
}
