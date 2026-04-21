// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api as app_api;
use claw_client::{
    AppConfig, Client, IpcJobSource, IpcScanRequest, IpcStreamEvent, QuarantineEntryStatus,
    ScanHistorySearchQuery,
};
use claw_core::domain::Verdict;
use claw_daemon::transport;
use std::{fs, path::Path, time::Duration};
use tempfile::tempdir;
use tokio::time::sleep;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sidecar_contract_supports_requests_and_streams() {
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

    let mut stream = connect_stream(&config).await;
    let mut client = connect_client(&config).await;

    let health = client
        .query_runtime_health()
        .await
        .expect("runtime health query");
    assert!(health.max_queue_depth > 0);

    let bootstrap = client
        .load_bootstrap_state()
        .await
        .expect("bootstrap snapshot");
    assert_eq!(bootstrap.capabilities.len(), 8);
    assert_eq!(bootstrap.runtime_health.pending_jobs, health.pending_jobs);
    assert_eq!(
        bootstrap.runtime_health.max_queue_depth,
        health.max_queue_depth
    );
    assert_eq!(
        bootstrap.runtime_health.remaining_capacity,
        health.remaining_capacity
    );
    assert_eq!(bootstrap.dashboard_summary.window_days, 7);
    assert_eq!(bootstrap.history_index.version, 1);
    assert_eq!(bootstrap.quarantine_counts.total, 0);
    assert!(bootstrap.recent_jobs.is_empty());

    let summary = client
        .load_dashboard_summary(Some(7))
        .await
        .expect("dashboard summary query");
    assert_eq!(summary.window_days, 7);
    assert_eq!(summary.today.scan_count, 0);
    assert_eq!(summary.findings_by_family.len(), 0);
    assert_eq!(summary.verdict_trend.len(), 7);

    let streamed_health = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let envelope = stream
                .recv()
                .await
                .expect("stream read")
                .expect("stream open");
            if let IpcStreamEvent::RuntimeHealth { health } = envelope.event {
                break health;
            }
        }
    })
    .await
    .expect("timed out waiting for stream health event");
    assert_eq!(streamed_health.pending_jobs, health.pending_jobs);
    assert_eq!(streamed_health.max_queue_depth, health.max_queue_depth);
    assert_eq!(
        streamed_health.remaining_capacity,
        health.remaining_capacity
    );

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

    let search_results = client
        .search_history(ScanHistorySearchQuery {
            path: Some(scan_dir.clone()),
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("history search");
    assert_eq!(search_results.len(), 1);
    assert_eq!(search_results[0].target_path, scan_dir);

    let drill_down = client
        .load_finding_drill_down(
            search_results[0].scan_id.clone(),
            search_results[0].files[0].path.clone(),
            search_results[0].files[0].finding_ids[0].clone(),
        )
        .await
        .expect("finding drill-down");
    assert_eq!(drill_down.scan_id, search_results[0].scan_id);
    assert_eq!(drill_down.file.path, search_results[0].files[0].path);

    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantine_review_journey_supports_inspect_export_and_restore() {
    let temp_dir = tempdir().expect("temporary directory");
    let runtime_dir = temp_dir.path().join("run");
    let history_dir = temp_dir.path().join("history");
    let quarantine_dir = temp_dir.path().join("quarantine");
    let export_dir = temp_dir.path().join("export");
    let restore_dir = temp_dir.path().join("restore");
    let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules");

    fs::create_dir_all(&history_dir).expect("history directory");
    fs::create_dir_all(&quarantine_dir).expect("quarantine directory");
    fs::create_dir_all(&export_dir).expect("export directory");
    fs::create_dir_all(&restore_dir).expect("restore directory");

    let ioc_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures/iocs/known_bad_sha256.txt");
    let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures/safe/abc.bin");

    let mut config = AppConfig::default();
    config.actions.dry_run = false;
    config.actions.quarantine_min_verdict = Verdict::LowRisk;
    config.history.path = history_dir;
    config.quarantine.path = quarantine_dir;
    config.rules.path = rules_dir;
    config.daemon.runtime_dir = runtime_dir;

    let ioc_database = app_api::load_ioc_database(&ioc_path).expect("load IOC database");
    let report =
        app_api::scan_target_without_history(&sample_path, false, Some(&ioc_database), &config)
            .expect("scan report");
    app_api::quarantine_scan_target_report(&report, &config).expect("quarantine entries");

    let server_config = config.clone();
    let server = tokio::spawn(async move {
        let _ = transport::serve(server_config, None).await;
    });

    let mut client = connect_client(&config).await;

    let entries = client
        .list_quarantine_entries(Some(10), Some(QuarantineEntryStatus::Active))
        .await
        .expect("list quarantine entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, QuarantineEntryStatus::Active);
    assert_eq!(
        entries[0].original_path,
        fs::canonicalize(&sample_path).expect("canonical sample path")
    );

    let loaded = client
        .load_quarantine_entry(entries[0].artifact_id.clone())
        .await
        .expect("load quarantine entry")
        .expect("quarantine entry should exist");
    assert_eq!(loaded, entries[0]);

    let export_result = client
        .export_quarantine_entry(entries[0].artifact_id.clone(), Some(export_dir.clone()))
        .await
        .expect("export quarantine entry");
    assert!(export_result.artifact_path.is_file());
    assert!(export_result.manifest_path.is_file());
    assert_eq!(
        export_result.export_directory,
        export_dir.join(&entries[0].artifact_id)
    );

    let restored_path = client
        .restore_quarantine_entry(entries[0].artifact_id.clone(), Some(restore_dir.clone()))
        .await
        .expect("restore quarantine entry");
    assert!(restored_path.is_file());
    assert!(restored_path.starts_with(&restore_dir));

    let restored_entry = client
        .load_quarantine_entry(entries[0].artifact_id.clone())
        .await
        .expect("reload quarantine entry")
        .expect("quarantine entry should exist");
    assert_eq!(restored_entry.status, QuarantineEntryStatus::Restored);
    assert!(restored_entry.restored_at.is_some());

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

async fn connect_stream(config: &AppConfig) -> claw_client::EventSubscription {
    loop {
        match Client::open_event_stream(config).await {
            Ok(stream) => return stream,
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}
