// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::fixture_path;
use crate::runtime::{
    daemon_loop::{DaemonCommandId, DaemonEventEnvelope, DaemonEventKind, DaemonServiceLoop},
    service::{WorkerCommand, WorkerEvent},
    submission::ScanJobSubmission,
};
use claw_scanner::{
    api::AppConfig,
    runtime::{JobSource, JobStatus, ScanRequestOwned},
};
use tempfile::tempdir;

#[test]
fn daemon_loop_pumps_commands_and_drains_events_with_command_ids() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut loopback = DaemonServiceLoop::new(config.clone(), None);

    let pending_cmd = loopback.submit(WorkerCommand::QueryPendingLen);
    let submit_cmd = loopback.submit(WorkerCommand::Submit {
        submission: submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Cli,
            &config,
        ),
    });
    let run_cmd = loopback.submit(WorkerCommand::RunUntilIdle);
    let drain_cmd = loopback.submit(WorkerCommand::DrainFinished);

    assert_eq!(loopback.pending_commands_len(), 4);
    assert_eq!(loopback.pending_events_len(), 0);

    let events = loopback.pump_all();

    assert_eq!(loopback.pending_commands_len(), 0);
    assert_eq!(loopback.pending_events_len(), 4);
    assert_eq!(events.len(), 4);

    expect_pending_len(&events[0], pending_cmd, 0);

    match &events[1].kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::Submitted { job_id },
        } => {
            assert_eq!(events[1].command_id, submit_cmd);
            assert_eq!(job_id.0, 1);
        }
        other => panic!("expected Submitted response, got {other:?}"),
    }

    match &events[2].kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::RunComplete { records },
        } => {
            assert_eq!(events[2].command_id, run_cmd);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id.0, 1);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected RunComplete response, got {other:?}"),
    }

    match &events[3].kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::FinishedDrained { records },
        } => {
            assert_eq!(events[3].command_id, drain_cmd);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id.0, 1);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected FinishedDrained response, got {other:?}"),
    }

    let drained = loopback.drain_events();
    assert_eq!(drained.len(), 4);
    assert_eq!(loopback.pending_events_len(), 0);
}

#[test]
fn daemon_loop_supports_multi_step_command_roundtrips() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut loopback = DaemonServiceLoop::new(config.clone(), None);

    let submit_cmd = loopback.submit(WorkerCommand::Submit {
        submission: submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Cli,
            &config,
        ),
    });
    let submit_event = loopback.pump_once().expect("submit should produce event");

    let job_id = match submit_event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::Submitted { job_id },
        } => {
            assert_eq!(submit_event.command_id, submit_cmd);
            job_id
        }
        other => panic!("expected Submitted response, got {other:?}"),
    };

    let status_cmd = loopback.submit(WorkerCommand::QueryStatus { job_id });
    let tick_cmd = loopback.submit(WorkerCommand::Tick);
    let failure_cmd = loopback.submit(WorkerCommand::QueryFailure { job_id });

    let events = loopback.pump_all();
    assert_eq!(events.len(), 3);

    match &events[0].kind {
        DaemonEventKind::Completed {
            event:
                WorkerEvent::Status {
                    job_id: event_job_id,
                    status,
                },
        } => {
            assert_eq!(events[0].command_id, status_cmd);
            assert_eq!(*event_job_id, job_id);
            assert_eq!(*status, Some(JobStatus::Queued));
        }
        other => panic!("expected Status response, got {other:?}"),
    }

    match &events[1].kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::TickComplete { record },
        } => {
            assert_eq!(events[1].command_id, tick_cmd);
            let record = record.as_ref().expect("tick should execute queued job");
            assert_eq!(record.job_id, job_id);
            assert_eq!(record.status, JobStatus::Finished);
        }
        other => panic!("expected TickComplete response, got {other:?}"),
    }

    match &events[2].kind {
        DaemonEventKind::Completed {
            event:
                WorkerEvent::Failure {
                    job_id: event_job_id,
                    message,
                },
        } => {
            assert_eq!(events[2].command_id, failure_cmd);
            assert_eq!(*event_job_id, job_id);
            assert!(message.is_none());
        }
        other => panic!("expected Failure response, got {other:?}"),
    }
}

#[test]
fn daemon_loop_roundtrips_yara_status_queries() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut loopback = DaemonServiceLoop::new(config, None);

    let command_id = loopback.submit(WorkerCommand::QueryYaraStatus);
    let event = loopback
        .pump_once()
        .expect("yara status should produce event");

    match &event.kind {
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
}

fn expect_pending_len(event: &DaemonEventEnvelope, command_id: DaemonCommandId, expected: usize) {
    match &event.kind {
        DaemonEventKind::Completed {
            event: WorkerEvent::PendingLen { pending },
        } => {
            assert_eq!(event.command_id, command_id);
            assert_eq!(*pending, expected);
        }
        other => panic!("expected PendingLen response, got {other:?}"),
    }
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
