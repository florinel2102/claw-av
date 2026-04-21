// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_core::domain::DetectionFamily;
use claw_ipc::*;
use std::path::PathBuf;

#[test]
fn serializes_bootstrap_state_command_and_event() {
    let command = IpcCommandEnvelope::new(1, IpcCommand::LoadBootstrapState);
    let rendered = serde_json::to_value(&command).expect("json");
    assert_eq!(rendered["protocol_version"], 1);
    assert_eq!(rendered["command"]["type"], "load_bootstrap_state");

    let state = IpcBootstrapState {
        captured_at: claw_core::domain::UtcTimestamp::from_rfc3339("2026-04-19T10:15:30.123Z")
            .expect("timestamp"),
        capabilities: bootstrap_capabilities(),
        runtime_health: IpcRuntimeHealth {
            pending_jobs: 4,
            max_queue_depth: 8,
            remaining_capacity: 4,
            yara_status: IpcYaraRuntimeStatus {
                enabled: true,
                rules_path: PathBuf::from("/tmp/rules"),
                state: IpcYaraRuntimeState::Loaded,
                compile_attempts: 1,
                files_tracked: 2,
                last_error: None,
            },
        },
        dashboard_summary: DashboardSummary {
            generated_at: claw_core::domain::UtcTimestamp::from_rfc3339("2026-04-18T10:15:30.123Z")
                .expect("timestamp"),
            window_days: 7,
            today: DashboardTodaySummary {
                scan_count: 2,
                file_count: 3,
                files_with_findings: 2,
                finding_count: 3,
                total_score: 35,
                latest_scan_at: None,
            },
            findings_by_family: vec![DashboardFamilySummary {
                family: DetectionFamily::Generic,
                finding_count: 3,
            }],
            verdict_trend: vec![DashboardVerdictTrendPoint {
                date: String::from("2026-04-18"),
                clean: 1,
                low_risk: 0,
                suspicious: 1,
                malicious: 0,
            }],
        },
        history_index: ScanHistoryIndex::default(),
        recent_jobs: vec![IpcJobSummary {
            cursor_id: Some(3),
            job_id: 17,
            status: IpcJobStatus::Finished,
            request: IpcScanRequest::File {
                path: PathBuf::from("/tmp/sample.bin"),
            },
            source: IpcJobSource::Cli,
            submitted_at: claw_core::domain::UtcTimestamp::from_rfc3339("2026-04-19T10:15:30.123Z")
                .expect("timestamp"),
        }],
        quarantine_counts: IpcQuarantineCounts {
            active: 1,
            restored: 2,
            deleted: 3,
            total: 6,
        },
    };

    let event = IpcEventEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        command_id: 1,
        kind: IpcEventKind::Completed {
            event: IpcEvent::BootstrapState {
                state: state.clone(),
            },
        },
    };
    let rendered = serde_json::to_value(&event).expect("json");
    assert_eq!(rendered["kind"]["event"]["type"], "bootstrap_state");
    assert_eq!(
        rendered["kind"]["event"]["state"]["quarantine_counts"]["total"],
        6
    );
    assert_eq!(
        rendered["kind"]["event"]["state"]["dashboard_summary"]["window_days"],
        7
    );

    let decoded =
        IpcEventEnvelope::from_json_line(&event.to_json_line().expect("encode")).expect("decode");
    match decoded.kind {
        IpcEventKind::Completed {
            event: IpcEvent::BootstrapState {
                state: decoded_state,
            },
        } => assert_eq!(decoded_state, state),
        other => panic!("expected bootstrap state event, got {other:?}"),
    }
}
