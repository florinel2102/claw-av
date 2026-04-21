use claw_core::domain::{FileContext, ScanReport};
use claw_ipc::*;
use std::path::PathBuf;

#[test]
fn serializes_command_envelope_with_protocol_version() {
    let envelope = IpcCommandEnvelope::new(7, IpcCommand::QueryYaraStatus);
    let rendered = serde_json::to_value(&envelope).expect("json");

    assert_eq!(rendered["protocol_version"], 1);
    assert_eq!(rendered["id"], 7);
    assert_eq!(rendered["command"]["type"], "query_yara_status");

    let decoded =
        IpcCommandEnvelope::from_json_line(&envelope.to_json_line().unwrap()).expect("decode");
    assert_eq!(decoded.protocol_version, IPC_PROTOCOL_VERSION);
    assert_eq!(decoded.id, 7);

    let shutdown = IpcCommandEnvelope::new(8, IpcCommand::Shutdown);
    let rendered = serde_json::to_value(&shutdown).expect("json");
    assert_eq!(rendered["command"]["type"], "shutdown");
}

#[test]
fn serializes_job_result_with_tagged_shape() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("hello.txt"),
            path: PathBuf::from("/tmp/hello.txt"),
            extension: Some(String::from("txt")),
            size: 11,
        },
        String::from("deadbeef"),
        Vec::new(),
    );
    let result = IpcJobResult::File(report);
    let rendered = serde_json::to_value(&result).expect("json");

    assert_eq!(rendered["result_type"], "file");
    assert_eq!(rendered["result"]["file"]["name"], "hello.txt");
}

#[test]
fn serializes_event_envelope_with_protocol_version() {
    let envelope = IpcEventEnvelope::failed(5, "daemon response channel is closed");
    let rendered = serde_json::to_value(&envelope).expect("json");

    assert_eq!(rendered["protocol_version"], 1);
    assert_eq!(rendered["command_id"], 5);
    assert_eq!(rendered["kind"]["status"], "failed");
}

#[test]
fn serializes_shutdown_command_and_event() {
    let command = IpcCommandEnvelope::new(12, IpcCommand::Shutdown);
    let rendered = serde_json::to_value(&command).expect("json");
    assert_eq!(rendered["command"]["type"], "shutdown");

    let event = IpcEventEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        command_id: 12,
        kind: IpcEventKind::Completed {
            event: IpcEvent::ShutdownRequested,
        },
    };
    let rendered = serde_json::to_value(&event).expect("json");
    assert_eq!(rendered["kind"]["event"]["type"], "shutdown_requested");
}

#[test]
fn serializes_subscription_ack_and_stream_envelopes() {
    let ack = IpcEventEnvelope::subscribed(11, 99);
    let rendered = serde_json::to_value(&ack).expect("json");

    assert_eq!(rendered["protocol_version"], 1);
    assert_eq!(rendered["command_id"], 11);
    assert_eq!(rendered["kind"]["status"], "completed");
    assert_eq!(rendered["kind"]["event"]["type"], "subscription_ready");
    assert_eq!(rendered["kind"]["event"]["subscription_id"], 99);

    let stream = IpcStreamEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        sequence_id: 3,
        event: IpcStreamEvent::RuntimeHealth {
            health: IpcRuntimeHealth {
                pending_jobs: 2,
                max_queue_depth: 8,
                remaining_capacity: 6,
                yara_status: IpcYaraRuntimeStatus {
                    enabled: true,
                    rules_path: PathBuf::from("/tmp/rules.yar"),
                    state: IpcYaraRuntimeState::Loaded,
                    compile_attempts: 4,
                    files_tracked: 12,
                    last_error: None,
                },
            },
        },
    };
    let rendered = serde_json::to_value(&stream).expect("json");

    assert_eq!(rendered["protocol_version"], 1);
    assert_eq!(rendered["sequence_id"], 3);
    assert_eq!(rendered["event"]["type"], "runtime_health");
    assert_eq!(rendered["event"]["health"]["pending_jobs"], 2);
}
