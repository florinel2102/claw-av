// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    api::AppConfig,
    domain::{QuarantineDetectorSnapshot, QuarantineEntry, QuarantineEntryStatus, Verdict},
    sqlite::connection::open_store_connection,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) fn seed_history_fixture(config: &AppConfig) {
    let connection = open_store_connection(config).expect("open store connection for test fixture");
    let sql = history_fixture_sql();
    connection
        .execute_batch(&sql)
        .expect("apply history sqlite fixture");
}

pub(crate) fn fixture_quarantine_entry(root: &Path) -> QuarantineEntry {
    let payload = load_quarantine_payload();

    QuarantineEntry {
        artifact_id: String::from("artifact-1"),
        status: QuarantineEntryStatus::Active,
        original_path: root.join("sample.exe"),
        original_name: String::from("sample.exe"),
        original_extension: Some(String::from("exe")),
        original_size: payload.len() as u64,
        quarantined_path: root
            .join("quarantine")
            .join("entries")
            .join("artifact-1")
            .join("sha256.enc"),
        sha256: String::from("sha256"),
        stored_at: crate::domain::UtcTimestamp::now(),
        restored_at: None,
        deleted_at: None,
        total_score: 80,
        verdict: Verdict::Suspicious,
        detector_snapshot: QuarantineDetectorSnapshot {
            finding_count: 0,
            detector_ids: Vec::new(),
            finding_ids: Vec::new(),
        },
        last_rescan: None,
        findings: Vec::new(),
    }
}

pub(crate) fn load_quarantine_payload() -> Vec<u8> {
    fs::read(fixture_path("quarantine_payload.bin")).expect("read quarantine payload fixture")
}

pub(crate) fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures/store")
        .join(name)
}

fn history_fixture_sql() -> String {
    fs::read_to_string(fixture_path("history_regression.sql")).expect("read history sqlite fixture")
}
