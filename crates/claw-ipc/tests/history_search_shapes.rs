// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_core::domain::{
    ScanHistoryEvent, ScanHistoryFileRecord, ScanHistoryReportType, ScanHistorySearchQuery,
    ScanHistorySummary, UtcTimestamp, Verdict,
};
use claw_ipc::{IpcCommand, IpcCommandEnvelope, IpcEvent, IpcEventEnvelope, IpcEventKind};
use std::path::PathBuf;

#[test]
fn history_search_command_roundtrips_json() {
    let query = ScanHistorySearchQuery {
        path: Some(PathBuf::from("/tmp/sample.bin")),
        sha256: Some(String::from("abc123")),
        verdict: Some(Verdict::Suspicious),
        scanned_from: Some(timestamp("2026-04-01T00:00:00.000Z")),
        scanned_to: Some(timestamp("2026-04-02T00:00:00.000Z")),
        limit: 12,
    };

    let envelope = IpcCommandEnvelope {
        protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
        id: 9,
        command: IpcCommand::SearchHistory {
            query: query.clone(),
        },
    };

    let json = serde_json::to_string(&envelope).expect("serialize search command");
    let decoded: IpcCommandEnvelope =
        serde_json::from_str(&json).expect("deserialize search command");

    assert_eq!(decoded, envelope);
    assert_eq!(decoded.command, IpcCommand::SearchHistory { query });
}

#[test]
fn history_search_event_roundtrips_json() {
    let event = IpcEvent::HistorySearchResults {
        events: vec![sample_history_event()],
    };
    let envelope = IpcEventEnvelope {
        protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
        command_id: 9,
        kind: IpcEventKind::Completed {
            event: event.clone(),
        },
    };

    let json = serde_json::to_string(&envelope).expect("serialize search event");
    let decoded: IpcEventEnvelope = serde_json::from_str(&json).expect("deserialize search event");

    assert_eq!(decoded, envelope);
    assert_eq!(decoded.kind, IpcEventKind::Completed { event });
}

fn sample_history_event() -> ScanHistoryEvent {
    ScanHistoryEvent {
        scan_id: String::from("scan-1"),
        scanned_at: timestamp("2026-04-01T00:00:00.000Z"),
        target_path: PathBuf::from("/tmp/sample.bin"),
        recursive: false,
        report_type: ScanHistoryReportType::SingleFile,
        files: vec![ScanHistoryFileRecord {
            sha256: String::from("abc123"),
            path: PathBuf::from("/tmp/sample.bin"),
            size: 1024,
            verdict: Verdict::Suspicious,
            total_score: 42,
            detector_ids: vec![String::from("tests.fixture")],
            finding_ids: vec![String::from("search_match")],
        }],
        issues: Vec::new(),
        summary: ScanHistorySummary {
            total_files: 1,
            files_with_findings: 1,
            batch_findings: 0,
            total_score: 42,
            highest_score: 42,
            skipped: 0,
            errors: 0,
        },
    }
}

fn timestamp(value: &str) -> UtcTimestamp {
    UtcTimestamp::from_rfc3339(value).expect("valid timestamp")
}
