// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_client::{
    AppConfig, BootstrapSession, ClientError, DaemonStartupDecision, DaemonStartupFailure,
    DaemonStartupFailureKind, DaemonStartupPolicy, DaemonStartupStage,
};
use claw_daemon::transport;
use std::{fs, io, path::PathBuf, time::Duration};
use tempfile::tempdir;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_policy_attaches_when_daemon_is_available() {
    let (_temp_dir, config) = test_config();
    let server = spawn_server(config.clone());

    let session = wait_for_attached(&config).await;
    assert_eq!(session.bootstrap_state().capabilities.len(), 8);

    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_policy_reports_launch_required_when_daemon_is_missing() {
    let (_temp_dir, config) = test_config();

    match BootstrapSession::connect_with_policy(
        &config,
        DaemonStartupPolicy::LaunchIfUnavailable,
        Duration::from_millis(100),
    )
    .await
    {
        DaemonStartupDecision::LaunchRequired(failure) => {
            assert_eq!(failure.kind, DaemonStartupFailureKind::Unavailable);
            assert_eq!(failure.stage, DaemonStartupStage::Connect);
            assert!(failure.endpoint.contains("claw-daemon"));
        }
        other => panic!("expected launch required, got {:?}", decision_label(&other)),
    }

    match BootstrapSession::connect_with_policy(
        &config,
        DaemonStartupPolicy::AttachOnly,
        Duration::from_millis(100),
    )
    .await
    {
        DaemonStartupDecision::FailFast(failure) => {
            assert_eq!(failure.kind, DaemonStartupFailureKind::Unavailable);
            assert_eq!(failure.stage, DaemonStartupStage::Connect);
        }
        other => panic!("expected fail-fast, got {:?}", decision_label(&other)),
    }
}

#[test]
fn startup_failure_classifier_distinguishes_incompatible_and_stale_errors() {
    let (_temp_dir, config) = test_config();

    let incompatible = DaemonStartupFailure::from_client_error(
        &config,
        DaemonStartupStage::BootstrapState,
        ClientError::Transport(claw_core::ClawError::Io {
            path: PathBuf::from("/tmp/claw-daemon"),
            source: io::Error::new(io::ErrorKind::InvalidData, "protocol version mismatch"),
        }),
    );
    assert_eq!(incompatible.kind, DaemonStartupFailureKind::Incompatible);

    let stale = DaemonStartupFailure::from_client_error(
        &config,
        DaemonStartupStage::EventStream,
        ClientError::Transport(claw_core::ClawError::Io {
            path: PathBuf::from("/tmp/claw-daemon"),
            source: io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"),
        }),
    );
    assert_eq!(stale.kind, DaemonStartupFailureKind::StaleConnection);

    let unavailable = DaemonStartupFailure::from_client_error(
        &config,
        DaemonStartupStage::Connect,
        ClientError::Transport(claw_core::ClawError::Io {
            path: PathBuf::from("/tmp/claw-daemon"),
            source: io::Error::new(io::ErrorKind::NotFound, "daemon missing"),
        }),
    );
    assert_eq!(unavailable.kind, DaemonStartupFailureKind::Unavailable);
}

fn test_config() -> (tempfile::TempDir, AppConfig) {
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
    (temp_dir, config)
}

fn spawn_server(config: AppConfig) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = transport::serve(config, None).await;
    })
}

fn decision_label(decision: &DaemonStartupDecision) -> &'static str {
    match decision {
        DaemonStartupDecision::Attached(_) => "attached",
        DaemonStartupDecision::LaunchRequired(_) => "launch_required",
        DaemonStartupDecision::FailFast(_) => "fail_fast",
    }
}

async fn wait_for_attached(config: &AppConfig) -> BootstrapSession {
    tokio::time::timeout(Duration::from_secs(5), async move {
        loop {
            match BootstrapSession::connect_with_policy(
                config,
                DaemonStartupPolicy::AttachOnly,
                Duration::from_millis(200),
            )
            .await
            {
                DaemonStartupDecision::Attached(session) => break session,
                DaemonStartupDecision::FailFast(failure)
                    if failure.kind == DaemonStartupFailureKind::Unavailable =>
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => panic!(
                    "expected attached session, got {:?}",
                    decision_label(&other)
                ),
            }
        }
    })
    .await
    .expect("timed out waiting for attached session")
}
