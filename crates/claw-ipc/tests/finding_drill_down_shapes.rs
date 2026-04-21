// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_core::domain::{
    ConfidenceLevel, DetectionEngine, DetectionFamily, EngineConfidence, EngineConfidenceTopic,
    Evidence, Finding, FindingAttribution, FindingDrillDown, ScanHistoryFileRecord,
    ScanHistoryReportType, UtcTimestamp, Verdict,
};
use claw_ipc::{IpcCommand, IpcCommandEnvelope, IpcEvent, IpcEventEnvelope, IpcEventKind};
use std::path::PathBuf;

#[test]
fn finding_drill_down_command_roundtrips_json() {
    let envelope = IpcCommandEnvelope {
        protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
        id: 42,
        command: IpcCommand::LoadFindingDrillDown {
            scan_id: String::from("scan-1"),
            file_path: PathBuf::from("/tmp/sample.bin"),
            finding_id: String::from("finding-1"),
        },
    };

    let json = serde_json::to_string(&envelope).expect("serialize drill-down command");
    let decoded: IpcCommandEnvelope =
        serde_json::from_str(&json).expect("deserialize drill-down command");

    assert_eq!(decoded, envelope);
}

#[test]
fn finding_drill_down_event_roundtrips_json() {
    let event = IpcEvent::FindingDrillDown {
        drill_down: sample_drill_down(),
    };
    let envelope = IpcEventEnvelope {
        protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
        command_id: 42,
        kind: IpcEventKind::Completed {
            event: event.clone(),
        },
    };

    let json = serde_json::to_string(&envelope).expect("serialize drill-down event");
    let decoded: IpcEventEnvelope =
        serde_json::from_str(&json).expect("deserialize drill-down event");

    assert_eq!(decoded, envelope);
    assert_eq!(decoded.kind, IpcEventKind::Completed { event });
}

fn sample_drill_down() -> FindingDrillDown {
    FindingDrillDown {
        scan_id: String::from("scan-1"),
        scanned_at: timestamp("2026-04-18T10:15:30.123Z"),
        target_path: PathBuf::from("/tmp/sample.bin"),
        report_type: ScanHistoryReportType::SingleFile,
        file: ScanHistoryFileRecord {
            sha256: String::from("abc123"),
            path: PathBuf::from("/tmp/sample.bin"),
            size: 1024,
            verdict: Verdict::Suspicious,
            total_score: 44,
            detector_ids: vec![String::from("heuristic.tests")],
            finding_ids: vec![String::from("finding-1")],
        },
        finding: Finding {
            id: String::from("finding-1"),
            title: String::from("suspicious sample"),
            severity: claw_core::domain::Severity::High,
            detector: String::from("heuristic.tests"),
            reason: String::from("matches heuristic"),
            attribution: FindingAttribution {
                engine: DetectionEngine::Heuristic,
                scope: claw_core::domain::FindingScope::Payload,
                family: Some(DetectionFamily::Generic),
            },
            semantic_role: None,
            evidence: vec![
                Evidence::heuristic("process launch").with_detail("command", "powershell -enc ..."),
            ],
            score: 44,
        },
        engine_confidence: vec![EngineConfidence {
            engine: DetectionEngine::Heuristic,
            topic: EngineConfidenceTopic::ScriptDownloaderChain,
            family: DetectionFamily::Generic,
            confidence: ConfidenceLevel::Medium,
            reason: String::from("heuristic signals line up"),
            matched_findings: vec![String::from("finding-1")],
        }],
    }
}

fn timestamp(value: &str) -> UtcTimestamp {
    UtcTimestamp::from_rfc3339(value).expect("valid timestamp")
}
