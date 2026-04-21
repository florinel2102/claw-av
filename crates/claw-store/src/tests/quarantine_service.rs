// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::quarantine_service::{finalize_deletion, finalize_restore},
    domain::QuarantineEntry,
    tests::fixture_support::{fixture_quarantine_entry, load_quarantine_payload},
};
use std::{fs, path::Path};
use tempfile::tempdir;

#[test]
fn removes_restored_file_when_status_update_fails() {
    let temp_dir = tempdir().expect("temporary directory");
    let restored_path = temp_dir.path().join("restored.bin");
    fs::write(&restored_path, b"payload").expect("write restored file");

    let error = finalize_restore(&restored_path, || {
        Err::<(), _>(crate::ClawError::Database {
            path: temp_dir.path().join("store.db"),
            message: String::from("synthetic failure"),
        })
    })
    .expect_err("database update should fail");

    assert!(!restored_path.exists());
    match error {
        crate::ClawError::Database { message, .. } => {
            assert_eq!(message, "synthetic failure");
        }
        other => panic!("expected database error, got {other}"),
    }
}

#[test]
fn restores_staged_artifact_when_delete_status_update_fails() {
    let temp_dir = tempdir().expect("temporary directory");
    let entry = synthetic_quarantine_entry(temp_dir.path());
    let payload = load_quarantine_payload();
    let artifact_dir = entry
        .quarantined_path
        .parent()
        .expect("quarantine artifact directory")
        .to_path_buf();
    fs::create_dir_all(&artifact_dir).expect("create quarantine artifact directory");
    fs::write(&entry.quarantined_path, payload).expect("write quarantine file");

    let error = finalize_deletion(&entry, || {
        Err::<(), _>(crate::ClawError::Database {
            path: temp_dir.path().join("store.db"),
            message: String::from("synthetic failure"),
        })
    })
    .expect_err("database update should fail");

    assert!(entry.quarantined_path.exists());
    assert_eq!(
        fs::read_dir(&artifact_dir)
            .expect("list quarantine artifact directory")
            .count(),
        1
    );
    match error {
        crate::ClawError::Database { message, .. } => {
            assert_eq!(message, "synthetic failure");
        }
        other => panic!("expected database error, got {other}"),
    }
}

#[test]
fn removes_staged_artifact_after_successful_delete_status_update() {
    let temp_dir = tempdir().expect("temporary directory");
    let entry = synthetic_quarantine_entry(temp_dir.path());
    let payload = load_quarantine_payload();
    let artifact_dir = entry
        .quarantined_path
        .parent()
        .expect("quarantine artifact directory")
        .to_path_buf();
    fs::create_dir_all(&artifact_dir).expect("create quarantine artifact directory");
    fs::write(&entry.quarantined_path, payload).expect("write quarantine file");

    finalize_deletion(&entry, || Ok(())).expect("delete staging should commit successfully");

    assert!(!entry.quarantined_path.exists());
    assert!(!artifact_dir.exists());
}

fn synthetic_quarantine_entry(root: &Path) -> QuarantineEntry {
    fixture_quarantine_entry(root)
}
