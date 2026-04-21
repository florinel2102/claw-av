// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_client::{AppConfig, Client, IpcCommand, IpcCommandEnvelope, IpcEventEnvelope};
use claw_daemon::transport;
use claw_ipc::IPC_PROTOCOL_VERSION;
use serde_json::json;
use std::{fs, time::Duration};
use tempfile::tempdir;
use tokio::time::sleep;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_and_daemon_accept_backward_compatible_protocol_envelopes() {
    let temp_dir = tempdir().expect("temporary directory");
    let runtime_dir = temp_dir.path().join("run");
    let history_dir = temp_dir.path().join("history");
    let quarantine_dir = temp_dir.path().join("quarantine");
    let rules_dir = temp_dir.path().join("rules");

    fs::create_dir_all(&history_dir).expect("history directory");
    fs::create_dir_all(&quarantine_dir).expect("quarantine directory");
    fs::create_dir_all(&rules_dir).expect("rules directory");

    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = history_dir;
    config.quarantine.path = quarantine_dir;
    config.rules.path = rules_dir;
    config.daemon.runtime_dir = runtime_dir;

    let server_config = config.clone();
    let server = tokio::spawn(async move {
        let _ = transport::serve(server_config, None).await;
    });

    let mut client = connect_client(&config).await;

    let health = client
        .query_runtime_health()
        .await
        .expect("runtime health query");
    assert!(health.max_queue_depth > 0);

    let mut command_json =
        serde_json::to_value(IpcCommandEnvelope::new(7, IpcCommand::QueryRuntimeHealth))
            .expect("serialize command envelope");
    let command_object = command_json
        .as_object_mut()
        .expect("command envelope should be a JSON object");
    command_object.remove("protocol_version");
    command_object.insert("future_minor_field".into(), json!({"ignored": true}));

    let decoded_command: IpcCommandEnvelope =
        serde_json::from_value(command_json).expect("decode backward-compatible command");
    assert_eq!(decoded_command.protocol_version, IPC_PROTOCOL_VERSION);
    assert!(matches!(
        decoded_command.command,
        IpcCommand::QueryRuntimeHealth
    ));

    let mut event_json =
        serde_json::to_value(IpcEventEnvelope::subscribed(7, 42)).expect("serialize event");
    let event_object = event_json
        .as_object_mut()
        .expect("event envelope should be a JSON object");
    event_object.remove("protocol_version");
    event_object.insert("future_minor_field".into(), json!("ignored"));

    let decoded_event: IpcEventEnvelope =
        serde_json::from_value(event_json).expect("decode backward-compatible event");
    assert_eq!(decoded_event.protocol_version, IPC_PROTOCOL_VERSION);
    assert_eq!(decoded_event.command_id, 7);

    let summary = client
        .load_dashboard_summary(Some(7))
        .await
        .expect("dashboard summary query");
    assert_eq!(summary.window_days, 7);

    server.abort();
    let _ = server.await;
}

async fn connect_client(config: &AppConfig) -> Client {
    loop {
        match Client::connect(config).await {
            Ok(client) => return client,
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}
