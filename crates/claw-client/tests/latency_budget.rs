// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_client::{AppConfig, Client, IpcJobSource, IpcScanRequest, ScanHistorySearchQuery};
use claw_daemon::transport;
use std::{fs, path::Path, time::Duration};
use tempfile::tempdir;
use tokio::time::{Instant, sleep};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dashboard_and_history_queries_stay_within_latency_budget() {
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
            .join("tests/fixtures/suspicious/encoded_command.ps1"),
        scan_dir.join("encoded_command.ps1"),
    )
    .expect("copy suspicious fixture");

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

    let job_id = client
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
        .expect("submit");
    assert!(job_id > 0);

    let records = client.run_until_idle().await.expect("run_until_idle");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].job_id, job_id);

    client
        .load_dashboard_summary(Some(7))
        .await
        .expect("dashboard warm-up");
    client
        .search_history(ScanHistorySearchQuery {
            path: Some(scan_dir.clone()),
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("history warm-up");

    let dashboard_budget = Duration::from_millis(500);
    let dashboard_started = Instant::now();
    let summary = tokio::time::timeout(dashboard_budget, client.load_dashboard_summary(Some(7)))
        .await
        .expect("dashboard summary should stay within budget")
        .expect("dashboard summary");
    assert_eq!(summary.window_days, 7);
    assert!(dashboard_started.elapsed() <= dashboard_budget);

    let history_budget = Duration::from_millis(500);
    let history_started = Instant::now();
    let results = tokio::time::timeout(
        history_budget,
        client.search_history(ScanHistorySearchQuery {
            path: Some(scan_dir.clone()),
            limit: 10,
            ..Default::default()
        }),
    )
    .await
    .expect("history search should stay within budget")
    .expect("history search");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].target_path, scan_dir);
    assert!(history_started.elapsed() <= history_budget);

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
