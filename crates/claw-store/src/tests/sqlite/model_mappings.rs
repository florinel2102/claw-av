// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::{
        DetectionFamily, Evidence, EvidenceKind, Finding, FindingAttribution,
        QuarantineDetectorSnapshot,
    },
    sqlite::models::{
        DbArtifactPathRow, DbArtifactRecord, DbArtifactRow, DbQuarantineEntryRow,
        DbQuarantineFindingRow, DbQuarantineRecord, DbScanFindingRow, severity_to_sql,
        timestamp_to_millis, verdict_to_sql,
    },
};

#[test]
fn maps_quarantine_record_into_domain_entry() {
    let stored_at = crate::domain::UtcTimestamp::now();
    let stored_at_ms = timestamp_to_millis(&stored_at).expect("timestamp millis");
    let detector_snapshot = QuarantineDetectorSnapshot {
        finding_count: 1,
        detector_ids: vec![String::from("yara.matches")],
        finding_ids: vec![String::from("test_finding")],
    };

    let record = DbQuarantineRecord {
        entry: DbQuarantineEntryRow {
            artifact_id: String::from("artifact-1"),
            status: String::from("active"),
            original_path: String::from("/tmp/sample.exe"),
            original_name: String::from("sample.exe"),
            original_extension: Some(String::from("exe")),
            original_size_bytes: 42,
            quarantined_path: String::from("/tmp/quarantine/artifact-1/sample.exe"),
            sha256: String::from("abc123"),
            stored_at_ms,
            restored_at_ms: None,
            deleted_at_ms: None,
            total_score: 70,
            verdict: String::from("malicious"),
            detector_snapshot_json: serde_json::to_string(&detector_snapshot)
                .expect("detector snapshot json"),
            last_rescan_json: None,
        },
        findings: vec![DbQuarantineFindingRow {
            id: 1,
            artifact_id: String::from("artifact-1"),
            finding_order: 0,
            finding_id: String::from("test_finding"),
            title: String::from("Test finding"),
            severity: String::from("high"),
            detector: String::from("yara.matches"),
            reason: String::from("Matched test rule"),
            score: 70,
            evidence_json: serde_json::to_string(&vec![Evidence {
                kind: EvidenceKind::Yara,
                summary: String::from("Rule matched"),
                details: Vec::new(),
            }])
            .expect("evidence json"),
            attribution_json: serde_json::to_string(&FindingAttribution::yara())
                .expect("attribution json"),
        }],
    };

    let entry = record.try_into_domain().expect("domain entry");

    assert_eq!(entry.artifact_id, "artifact-1");
    assert_eq!(entry.total_score, 70);
    assert_eq!(entry.detector_snapshot.finding_count, 1);
    assert_eq!(entry.findings.len(), 1);
    assert_eq!(entry.findings[0].detector, "yara.matches");
    assert_eq!(entry.findings[0].attribution, FindingAttribution::yara());
}

#[test]
fn maps_artifact_record_into_domain_hash_entry() {
    let first_seen = crate::domain::UtcTimestamp::now();
    let first_seen_ms = timestamp_to_millis(&first_seen).expect("first seen millis");

    let record = DbArtifactRecord {
        artifact: DbArtifactRow {
            sha256: String::from("deadbeef"),
            first_seen_ms,
            last_seen_ms: first_seen_ms,
            observation_count: 2,
            latest_verdict: String::from("suspicious"),
            latest_score: 55,
            latest_size_bytes: 1234,
            last_scan_id: String::from("scan-1"),
            latest_detector_ids_json: serde_json::to_string(&vec![String::from("yara.matches")])
                .expect("detector ids json"),
            latest_finding_ids_json: serde_json::to_string(&vec![String::from("finding-1")])
                .expect("finding ids json"),
        },
        paths: vec![DbArtifactPathRow {
            sha256: String::from("deadbeef"),
            path: String::from("/tmp/archive.zip::payload.exe"),
            is_virtual: true,
            first_seen_ms,
            last_seen_ms: first_seen_ms,
            observations: 2,
        }],
    };

    let entry = record.try_into_domain().expect("hash entry");

    assert_eq!(entry.sha256, "deadbeef");
    assert_eq!(entry.observation_count, 2);
    assert_eq!(entry.latest_score, 55);
    assert_eq!(entry.path_history.len(), 1);
    assert!(entry.path_history[0].is_virtual);
}

#[test]
fn rejects_invalid_enum_values_in_sqlite_rows() {
    let row = DbScanFindingRow {
        id: 1,
        scan_file_id: 1,
        finding_order: 0,
        finding_id: String::from("finding-1"),
        title: String::from("Broken finding"),
        severity: String::from("urgent"),
        detector: String::from("tests.detector"),
        reason: String::from("Broken severity"),
        score: 1,
        evidence_json: String::from("[]"),
        attribution_json: serde_json::to_string(&FindingAttribution::heuristic(Some(
            DetectionFamily::Script,
        )))
        .expect("attribution json"),
    };

    let error = Finding::try_from(row).expect_err("invalid severity should fail");
    assert!(
        error
            .to_string()
            .contains("invalid severity value 'urgent'")
    );
}

#[test]
fn serializes_enums_to_expected_sql_values() {
    assert_eq!(verdict_to_sql(crate::domain::Verdict::LowRisk), "low_risk");
    assert_eq!(
        severity_to_sql(crate::domain::Severity::Critical),
        "critical"
    );
}
