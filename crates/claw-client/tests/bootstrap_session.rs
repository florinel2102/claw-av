// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_client::{AppConfig, BootstrapSession, IpcJobSource, IpcScanRequest, IpcStreamEvent};
use claw_daemon::transport;
use std::{fs, path::Path, time::Duration};
use tempfile::tempdir;
use tokio::time::{sleep, timeout};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_session_reconnects_after_daemon_restart() {
    let temp_dir = tempdir().expect("temporary directory");
    let scan_dir = temp_dir.path().join("scan");
    let runtime_dir = temp_dir.path().join("run");
    let history_dir = temp_dir.path().join("history");
    let quarantine_dir = temp_dir.path().join("quarantine");
    let rules_dir = temp_dir.path().join("rules");

    fs::create_dir_all(&scan_dir).expect("scan directory");
    fs::create_dir_all(&history_dir).expect("history directory");
    fs::create_dir_all(&quarantine_dir).expect("quarantine directory");
    fs::create_dir_all(&rules_dir).expect("rules directory");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("tests/fixtures/safe/hello.txt"),
        scan_dir.join("hello.txt"),
    )
    .expect("copy safe fixture");

    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = history_dir;
    config.quarantine.path = quarantine_dir;
    config.rules.path = rules_dir;
    config.daemon.runtime_dir = runtime_dir;

    let first_server = spawn_server(config.clone());
    let mut session = connect_session(&config).await;

    assert_eq!(session.bootstrap_state().capabilities.len(), 8);
    assert!(session.bootstrap_state().recent_jobs.is_empty());

    let first_job_id = session
        .client_mut()
        .submit_scan(
            IpcScanRequest::Directory {
                path: scan_dir.clone(),
                recursive: true,
            },
            IpcJobSource::Cli,
            config.clone(),
            None,
        )
        .await
        .expect("submit scan before restart");
    assert!(first_job_id > 0);

    session
        .client_mut()
        .run_until_idle()
        .await
        .expect("run until idle before restart");

    first_server.abort();
    let _ = first_server.await;
    sleep(Duration::from_millis(100)).await;

    let second_server = spawn_server(config.clone());
    session
        .reconnect(&config)
        .await
        .expect("reconnect after daemon restart");

    let bootstrap = session.bootstrap_state();
    assert_eq!(bootstrap.capabilities.len(), 8);
    assert!(
        bootstrap
            .recent_jobs
            .iter()
            .any(|job| job.job_id == first_job_id),
        "bootstrap snapshot should rebuild the recent job list"
    );

    let second_job_id = session
        .client_mut()
        .submit_scan(
            IpcScanRequest::Directory {
                path: scan_dir.clone(),
                recursive: true,
            },
            IpcJobSource::Cli,
            config.clone(),
            None,
        )
        .await
        .expect("submit scan after reconnect");
    assert!(second_job_id > 0);

    session
        .client_mut()
        .run_until_idle()
        .await
        .expect("run until idle after reconnect");

    let envelope = timeout(Duration::from_secs(10), async {
        loop {
            if let Some(envelope) = session.recv_event().await.expect("stream read") {
                break envelope;
            }
        }
    })
    .await
    .expect("timed out waiting for event after reconnect");
    assert_eq!(envelope.protocol_version, 1);
    assert!(envelope.sequence_id > 0);
    assert!(matches!(
        envelope.event,
        IpcStreamEvent::JobLifecycle { .. }
            | IpcStreamEvent::ScanProgress { .. }
            | IpcStreamEvent::RuntimeHealth { .. }
    ));

    second_server.abort();
    let _ = second_server.await;
}

async fn connect_session(config: &AppConfig) -> BootstrapSession {
    loop {
        match BootstrapSession::connect(config).await {
            Ok(session) => return session,
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}

fn spawn_server(config: AppConfig) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = transport::serve(config, None).await;
    })
}
