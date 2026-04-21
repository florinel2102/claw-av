// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::fixture_path;
use crate::runtime::{
    async_daemon_loop::AsyncDaemonLoopHandle,
    daemon_loop::DaemonEventKind,
    service::{WorkerCommand, WorkerEvent},
    submission::ScanJobSubmission,
};
use claw_scanner::{
    api::AppConfig,
    runtime::{JobSource, JobStatus, ScanRequestOwned},
};
use tempfile::tempdir;

#[tokio::test(flavor = "current_thread")]
async fn async_daemon_loop_processes_commands_in_order() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut handle = AsyncDaemonLoopHandle::spawn(config.clone(), None);

    let submit_cmd = handle
        .submit(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File { path: sample_path },
                JobSource::Cli,
                &config,
            ),
        })
        .expect("submit channel should accept command");
    let run_cmd = handle
        .submit(WorkerCommand::RunUntilIdle)
        .expect("submit channel should accept command");
    let drain_cmd = handle
        .submit(WorkerCommand::DrainFinished)
        .expect("submit channel should accept command");

    let submit_event = handle.recv().await.expect("submit event should arrive");
    match submit_event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::Submitted { job_id },
        } => {
            assert_eq!(submit_event.command_id, submit_cmd);
            assert_eq!(job_id.0, 1);
        }
        other => panic!("expected Submitted response, got {other:?}"),
    }

    let run_event = handle.recv().await.expect("run event should arrive");
    match run_event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::RunComplete { records },
        } => {
            assert_eq!(run_event.command_id, run_cmd);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id.0, 1);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected RunComplete response, got {other:?}"),
    }

    let drain_event = handle.recv().await.expect("drain event should arrive");
    match drain_event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::FinishedDrained { records },
        } => {
            assert_eq!(drain_event.command_id, drain_cmd);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id.0, 1);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected FinishedDrained response, got {other:?}"),
    }

    assert!(handle.try_recv().is_none());
    handle.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn async_daemon_loop_supports_query_then_tick_roundtrip() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut handle = AsyncDaemonLoopHandle::spawn(config.clone(), None);

    let submit_cmd = handle
        .submit(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File { path: sample_path },
                JobSource::Cli,
                &config,
            ),
        })
        .expect("submit channel should accept command");
    let submitted = handle.recv().await.expect("submit event should arrive");
    let job_id = match submitted.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::Submitted { job_id },
        } => {
            assert_eq!(submitted.command_id, submit_cmd);
            job_id
        }
        other => panic!("expected Submitted response, got {other:?}"),
    };

    let status_cmd = handle
        .submit(WorkerCommand::QueryStatus { job_id })
        .expect("status query should be accepted");
    let tick_cmd = handle
        .submit(WorkerCommand::Tick)
        .expect("tick should be accepted");

    let status_event = handle.recv().await.expect("status event should arrive");
    match status_event.kind {
        DaemonEventKind::Completed {
            event:
                WorkerEvent::Status {
                    job_id: event_job_id,
                    status,
                },
        } => {
            assert_eq!(status_event.command_id, status_cmd);
            assert_eq!(event_job_id, job_id);
            assert_eq!(status, Some(JobStatus::Queued));
        }
        other => panic!("expected Status response, got {other:?}"),
    }

    let tick_event = handle.recv().await.expect("tick event should arrive");
    match tick_event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::TickComplete { record },
        } => {
            assert_eq!(tick_event.command_id, tick_cmd);
            let record = record.expect("tick should execute one job");
            assert_eq!(record.job_id, job_id);
            assert_eq!(record.status, JobStatus::Finished);
        }
        other => panic!("expected TickComplete response, got {other:?}"),
    }

    handle.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn async_daemon_loop_roundtrips_yara_status_queries() {
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let mut handle = AsyncDaemonLoopHandle::spawn(config, None);

    let command_id = handle
        .submit(WorkerCommand::QueryYaraStatus)
        .expect("yara status query should be accepted");
    let event = handle
        .recv()
        .await
        .expect("yara status event should arrive");

    match event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::YaraStatus { status },
        } => {
            assert_eq!(event.command_id, command_id);
            assert!(!status.enabled);
            assert_eq!(
                status.state,
                crate::runtime::yara_runtime::YaraRuntimeState::Disabled
            );
        }
        other => panic!("expected YaraStatus response, got {other:?}"),
    }

    handle.shutdown().await;
}

fn submission(
    request: ScanRequestOwned,
    source: JobSource,
    config: &AppConfig,
) -> ScanJobSubmission {
    ScanJobSubmission {
        request,
        source,
        config: config.clone(),
        ioc_path: None,
    }
}
