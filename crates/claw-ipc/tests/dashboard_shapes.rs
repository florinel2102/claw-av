use claw_core::domain::DetectionFamily;
use claw_ipc::*;

#[test]
fn serializes_dashboard_summary_command_and_event() {
    let command = IpcCommandEnvelope::new(
        1,
        IpcCommand::LoadDashboardSummary {
            window_days: Some(7),
        },
    );
    let rendered = serde_json::to_value(&command).expect("json");
    assert_eq!(rendered["command"]["type"], "load_dashboard_summary");
    assert_eq!(rendered["command"]["window_days"], 7);

    let summary = DashboardSummary {
        generated_at: claw_core::domain::UtcTimestamp::from_rfc3339("2026-04-18T10:15:30.123Z")
            .expect("timestamp"),
        window_days: 7,
        today: DashboardTodaySummary {
            scan_count: 2,
            file_count: 3,
            files_with_findings: 2,
            finding_count: 4,
            total_score: 35,
            latest_scan_at: None,
        },
        findings_by_family: vec![DashboardFamilySummary {
            family: DetectionFamily::Script,
            finding_count: 3,
        }],
        verdict_trend: vec![DashboardVerdictTrendPoint {
            date: String::from("2026-04-18"),
            clean: 1,
            low_risk: 0,
            suspicious: 1,
            malicious: 0,
        }],
    };

    let event = IpcEventEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        command_id: 1,
        kind: IpcEventKind::Completed {
            event: IpcEvent::DashboardSummary {
                summary: summary.clone(),
            },
        },
    };
    let rendered = serde_json::to_value(&event).expect("json");
    assert_eq!(rendered["kind"]["event"]["type"], "dashboard_summary");
    assert_eq!(rendered["kind"]["event"]["summary"]["window_days"], 7);

    let decoded =
        IpcEventEnvelope::from_json_line(&event.to_json_line().expect("encode")).expect("decode");
    match decoded.kind {
        IpcEventKind::Completed {
            event:
                IpcEvent::DashboardSummary {
                    summary: decoded_summary,
                },
        } => assert_eq!(decoded_summary, summary),
        other => panic!("expected dashboard summary event, got {other:?}"),
    }
}
