// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::fixture_path;
use crate::runtime::{
    service::{ScanWorkerService, WorkerCommand, WorkerEvent},
    submission::ScanJobSubmission,
};
use claw_scanner::{
    api::AppConfig,
    domain::Verdict,
    runtime::{JobResult, JobSource, JobStatus, ScanRequestOwned},
};
use std::fs;
use tempfile::tempdir;

#[test]
fn service_handles_worker_commands_and_exposes_job_state() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let missing_path = temp_dir.path().join("missing.bin");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config.clone(), None);

    let first_job = match service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File {
                    path: sample_path.clone(),
                },
                JobSource::Cli,
                &config,
            ),
        })
        .expect("submit should succeed")
    {
        WorkerEvent::Submitted { job_id } => job_id,
        other => panic!("expected Submitted event, got {other:?}"),
    };

    let second_job = match service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File {
                    path: missing_path.clone(),
                },
                JobSource::Watcher,
                &config,
            ),
        })
        .expect("submit should succeed")
    {
        WorkerEvent::Submitted { job_id } => job_id,
        other => panic!("expected Submitted event, got {other:?}"),
    };

    match service
        .handle(WorkerCommand::QueryPendingLen)
        .expect("pending query should succeed")
    {
        WorkerEvent::PendingLen { pending } => assert_eq!(pending, 2),
        other => panic!("expected PendingLen event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::QueryCapacity)
        .expect("capacity query should succeed")
    {
        WorkerEvent::Capacity {
            pending,
            max_depth,
            remaining,
        } => {
            assert_eq!(pending, 2);
            assert_eq!(max_depth, config.daemon.max_queue_depth);
            assert_eq!(remaining, max_depth - pending);
        }
        other => panic!("expected Capacity event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::ListPending)
        .expect("pending listing should succeed")
    {
        WorkerEvent::PendingJobs { jobs } => {
            assert_eq!(jobs.len(), 2);
            assert_eq!(jobs[0].job_id, first_job);
            assert_eq!(jobs[0].source, JobSource::Cli);
            assert_eq!(jobs[1].job_id, second_job);
            assert_eq!(jobs[1].source, JobSource::Watcher);
        }
        other => panic!("expected PendingJobs event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::Cancel { job_id: second_job })
        .expect("cancel should succeed")
    {
        WorkerEvent::Cancelled { record } => {
            let record = record.expect("queued job should be cancellable");
            assert_eq!(record.job_id, second_job);
            assert_eq!(record.status, JobStatus::Cancelled);
        }
        other => panic!("expected Cancelled event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::RunUntilIdle)
        .expect("run should succeed")
    {
        WorkerEvent::RunComplete { records } => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id, first_job);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected RunComplete event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::QueryStatus { job_id: first_job })
        .expect("status query should succeed")
    {
        WorkerEvent::Status { job_id, status } => {
            assert_eq!(job_id, first_job);
            assert_eq!(status, Some(JobStatus::Finished));
        }
        other => panic!("expected Status event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::QueryStatus { job_id: second_job })
        .expect("status query should succeed")
    {
        WorkerEvent::Status { job_id, status } => {
            assert_eq!(job_id, second_job);
            assert_eq!(status, Some(JobStatus::Cancelled));
        }
        other => panic!("expected Status event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::QueryResult { job_id: first_job })
        .expect("result query should succeed")
    {
        WorkerEvent::Result { job_id, result } => {
            assert_eq!(job_id, first_job);
            match result.expect("finished result should exist") {
                JobResult::File(report) => assert_eq!(report.verdict, Verdict::Clean),
                other => panic!("expected file result, got {other:?}"),
            }
        }
        other => panic!("expected Result event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::QueryFailure { job_id: second_job })
        .expect("failure query should succeed")
    {
        WorkerEvent::Failure { job_id, message } => {
            assert_eq!(job_id, second_job);
            assert!(message.is_none());
        }
        other => panic!("expected Failure event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::DrainFinished)
        .expect("drain should succeed")
    {
        WorkerEvent::FinishedDrained { records } => {
            assert_eq!(records.len(), 2);
            assert_eq!(records[0].job_id, second_job);
            assert_eq!(records[0].status, JobStatus::Cancelled);
            assert_eq!(records[1].job_id, first_job);
            assert_eq!(records[1].status, JobStatus::Finished);
        }
        other => panic!("expected FinishedDrained event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::ListRecent {
            limit: None,
            before_id: None,
        })
        .expect("recent jobs listing should succeed")
    {
        WorkerEvent::RecentJobs { jobs } => {
            assert_eq!(jobs.len(), 2);
            assert_eq!(jobs[0].summary.job_id, second_job);
            assert_eq!(jobs[0].summary.status, JobStatus::Cancelled);
            assert_eq!(jobs[1].summary.job_id, first_job);
            assert_eq!(jobs[1].summary.status, JobStatus::Finished);
        }
        other => panic!("expected RecentJobs event, got {other:?}"),
    }
}

#[test]
fn service_lists_recent_lifecycle_events_for_completed_jobs() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config.clone(), None);

    match service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File { path: sample_path },
                JobSource::Cli,
                &config,
            ),
        })
        .expect("submit should succeed")
    {
        WorkerEvent::Submitted { .. } => {}
        other => panic!("expected Submitted event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::RunUntilIdle)
        .expect("run should succeed")
    {
        WorkerEvent::RunComplete { records } => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected RunComplete event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::ListEvents {
            limit: 3,
            before_id: None,
        })
        .expect("event listing should succeed")
    {
        WorkerEvent::RecentEvents { events } => {
            assert_eq!(events.len(), 3);
            assert_eq!(
                events[0].event.kind,
                crate::runtime::queue::JobEventKind::Finished
            );
            assert_eq!(
                events[1].event.kind,
                crate::runtime::queue::JobEventKind::Started
            );
            assert_eq!(
                events[2].event.kind,
                crate::runtime::queue::JobEventKind::Submitted
            );
            assert_eq!(events[0].event.source, Some(JobSource::Cli));
            assert!(matches!(
                events[0].event.request,
                Some(ScanRequestOwned::File { .. })
            ));
        }
        other => panic!("expected RecentEvents event, got {other:?}"),
    }
}

#[test]
fn service_includes_actions_dispatched_events_for_actionable_results() {
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.actions.dry_run = true;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config.clone(), None);

    match service
        .handle(WorkerCommand::Submit {
            submission: ScanJobSubmission {
                request: ScanRequestOwned::File { path: sample_path },
                source: JobSource::DaemonApi,
                config: config.clone(),
                ioc_path: Some(ioc_path),
            },
        })
        .expect("submit should succeed")
    {
        WorkerEvent::Submitted { .. } => {}
        other => panic!("expected Submitted event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::RunUntilIdle)
        .expect("run should succeed")
    {
        WorkerEvent::RunComplete { records } => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].status, JobStatus::Finished);
        }
        other => panic!("expected RunComplete event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::ListEvents {
            limit: 4,
            before_id: None,
        })
        .expect("event listing should succeed")
    {
        WorkerEvent::RecentEvents { events } => {
            assert_eq!(events.len(), 4);
            assert_eq!(
                events[0].event.kind,
                crate::runtime::queue::JobEventKind::Finished
            );
            assert_eq!(
                events[1].event.kind,
                crate::runtime::queue::JobEventKind::ActionsDispatched
            );
            assert_eq!(events[1].event.source, Some(JobSource::DaemonApi));
            let detail = events[1]
                .event
                .detail
                .as_deref()
                .expect("actions event should include detail");
            assert!(detail.contains("dry_run=true"));
            assert!(detail.contains("planned_actions=2"));
        }
        other => panic!("expected RecentEvents event, got {other:?}"),
    }
}

#[test]
fn service_reloads_runtime_limits_without_restart() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.daemon.max_queue_depth = 1;
    config.daemon.recent_jobs_limit = 2;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config.clone(), None);

    match service
        .handle(WorkerCommand::QueryCapacity)
        .expect("capacity query should succeed")
    {
        WorkerEvent::Capacity { max_depth, .. } => assert_eq!(max_depth, 1),
        other => panic!("expected Capacity event, got {other:?}"),
    }

    let mut reloaded = config.clone();
    reloaded.daemon.max_queue_depth = 3;
    reloaded.daemon.recent_jobs_limit = 5;

    match service
        .handle(WorkerCommand::ReloadConfig { config: reloaded })
        .expect("reload should succeed")
    {
        WorkerEvent::ConfigReloaded {
            max_queue_depth,
            recent_jobs_limit,
            yara_status,
        } => {
            assert_eq!(max_queue_depth, 3);
            assert_eq!(recent_jobs_limit, 5);
            assert_eq!(
                yara_status.state,
                crate::runtime::yara_runtime::YaraRuntimeState::Disabled
            );
        }
        other => panic!("expected ConfigReloaded event, got {other:?}"),
    }

    match service
        .handle(WorkerCommand::QueryCapacity)
        .expect("capacity query should succeed")
    {
        WorkerEvent::Capacity { max_depth, .. } => assert_eq!(max_depth, 3),
        other => panic!("expected Capacity event, got {other:?}"),
    }
}

#[test]
fn service_reports_idle_tick_when_nothing_is_enqueued() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config, None);

    match service
        .handle(WorkerCommand::Tick)
        .expect("idle tick should succeed")
    {
        WorkerEvent::TickComplete { record } => assert!(record.is_none()),
        other => panic!("expected TickComplete event, got {other:?}"),
    }
}

#[test]
fn service_returns_queue_full_event_when_capacity_is_exhausted() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.daemon.max_queue_depth = 1;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config.clone(), None);

    let first_submit = service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File {
                    path: sample_path.clone(),
                },
                JobSource::Cli,
                &config,
            ),
        })
        .expect("first submit should succeed");
    assert!(matches!(first_submit, WorkerEvent::Submitted { .. }));

    match service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File { path: sample_path },
                JobSource::Watcher,
                &config,
            ),
        })
        .expect("queue-full submit should not fail transport")
    {
        WorkerEvent::QueueFull { max_depth } => assert_eq!(max_depth, 1),
        other => panic!("expected QueueFull event, got {other:?}"),
    }
}

#[test]
fn service_lists_persisted_events_after_restart() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    {
        let mut first_service = ScanWorkerService::new(config.clone(), None);
        match first_service
            .handle(WorkerCommand::Submit {
                submission: submission(
                    ScanRequestOwned::File { path: sample_path },
                    JobSource::Cli,
                    &config,
                ),
            })
            .expect("submit should succeed")
        {
            WorkerEvent::Submitted { .. } => {}
            other => panic!("expected Submitted event, got {other:?}"),
        }

        match first_service
            .handle(WorkerCommand::RunUntilIdle)
            .expect("run should succeed")
        {
            WorkerEvent::RunComplete { records } => {
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].status, JobStatus::Finished);
            }
            other => panic!("expected RunComplete event, got {other:?}"),
        }
    }

    let mut restarted_service = ScanWorkerService::new(config, None);
    match restarted_service
        .handle(WorkerCommand::ListEvents {
            limit: 3,
            before_id: None,
        })
        .expect("event listing should succeed")
    {
        WorkerEvent::RecentEvents { events } => {
            assert_eq!(events.len(), 3);
            assert_eq!(
                events[0].event.kind,
                crate::runtime::queue::JobEventKind::Finished
            );
            assert_eq!(
                events[1].event.kind,
                crate::runtime::queue::JobEventKind::Started
            );
            assert_eq!(
                events[2].event.kind,
                crate::runtime::queue::JobEventKind::Submitted
            );
            assert_eq!(events[0].event.source, Some(JobSource::Cli));
            assert!(matches!(
                events[0].event.request,
                Some(ScanRequestOwned::File { .. })
            ));
        }
        other => panic!("expected RecentEvents event, got {other:?}"),
    }
}

#[test]
fn service_lists_persisted_recent_jobs_after_restart() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    {
        let mut first_service = ScanWorkerService::new(config.clone(), None);
        match first_service
            .handle(WorkerCommand::Submit {
                submission: submission(
                    ScanRequestOwned::File {
                        path: sample_path.clone(),
                    },
                    JobSource::Cli,
                    &config,
                ),
            })
            .expect("submit should succeed")
        {
            WorkerEvent::Submitted { .. } => {}
            other => panic!("expected Submitted event, got {other:?}"),
        }

        match first_service
            .handle(WorkerCommand::RunUntilIdle)
            .expect("run should succeed")
        {
            WorkerEvent::RunComplete { records } => {
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].status, JobStatus::Finished);
            }
            other => panic!("expected RunComplete event, got {other:?}"),
        }
    }

    let mut restarted_service = ScanWorkerService::new(config, None);
    match restarted_service
        .handle(WorkerCommand::ListRecent {
            limit: None,
            before_id: None,
        })
        .expect("recent listing should succeed")
    {
        WorkerEvent::RecentJobs { jobs } => {
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].summary.status, JobStatus::Finished);
            assert_eq!(jobs[0].summary.source, JobSource::Cli);
            assert!(matches!(
                jobs[0].summary.request,
                ScanRequestOwned::File { .. }
            ));
        }
        other => panic!("expected RecentJobs event, got {other:?}"),
    }
}

#[test]
fn service_paginates_persisted_recent_jobs_with_cursor() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    {
        let mut first_service = ScanWorkerService::new(config.clone(), None);
        for _ in 0..3 {
            match first_service
                .handle(WorkerCommand::Submit {
                    submission: submission(
                        ScanRequestOwned::File {
                            path: sample_path.clone(),
                        },
                        JobSource::Cli,
                        &config,
                    ),
                })
                .expect("submit should succeed")
            {
                WorkerEvent::Submitted { .. } => {}
                other => panic!("expected Submitted event, got {other:?}"),
            }

            match first_service
                .handle(WorkerCommand::RunUntilIdle)
                .expect("run should succeed")
            {
                WorkerEvent::RunComplete { records } => {
                    assert_eq!(records.len(), 1);
                    assert_eq!(records[0].status, JobStatus::Finished);
                }
                other => panic!("expected RunComplete event, got {other:?}"),
            }
        }
    }

    let mut restarted_service = ScanWorkerService::new(config, None);
    let first_page = match restarted_service
        .handle(WorkerCommand::ListRecent {
            limit: Some(2),
            before_id: None,
        })
        .expect("first page listing should succeed")
    {
        WorkerEvent::RecentJobs { jobs } => jobs,
        other => panic!("expected RecentJobs event, got {other:?}"),
    };
    assert_eq!(first_page.len(), 2);
    let first_page_cursor = first_page[0]
        .cursor_id
        .expect("persisted job should expose cursor id");
    assert_eq!(first_page[0].summary.job_id.0, 2);
    assert_eq!(first_page[1].summary.job_id.0, 3);

    match restarted_service
        .handle(WorkerCommand::ListRecent {
            limit: Some(2),
            before_id: Some(first_page_cursor),
        })
        .expect("second page listing should succeed")
    {
        WorkerEvent::RecentJobs { jobs } => {
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].summary.job_id.0, 1);
        }
        other => panic!("expected RecentJobs event, got {other:?}"),
    }
}

#[test]
fn service_marks_stale_queued_jobs_as_failed_after_restart() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    {
        let mut first_service = ScanWorkerService::new(config.clone(), None);
        match first_service
            .handle(WorkerCommand::Submit {
                submission: submission(
                    ScanRequestOwned::File {
                        path: sample_path.clone(),
                    },
                    JobSource::Cli,
                    &config,
                ),
            })
            .expect("submit should succeed")
        {
            WorkerEvent::Submitted { .. } => {}
            other => panic!("expected Submitted event, got {other:?}"),
        }
    }

    let mut restarted_service = ScanWorkerService::new(config, None);
    match restarted_service
        .handle(WorkerCommand::ListRecent {
            limit: None,
            before_id: None,
        })
        .expect("recent listing should succeed")
    {
        WorkerEvent::RecentJobs { jobs } => {
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].summary.status, JobStatus::Failed);
            assert_eq!(jobs[0].summary.source, JobSource::Cli);
            assert!(matches!(
                jobs[0].summary.request,
                ScanRequestOwned::File { .. }
            ));
        }
        other => panic!("expected RecentJobs event, got {other:?}"),
    }
}

#[test]
fn service_deduplicates_watcher_submissions_for_same_path() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut service = ScanWorkerService::new(config.clone(), None);

    let first_submit = service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File {
                    path: sample_path.clone(),
                },
                JobSource::Watcher,
                &config,
            ),
        })
        .expect("first submit should succeed");

    let second_submit = service
        .handle(WorkerCommand::Submit {
            submission: submission(
                ScanRequestOwned::File {
                    path: sample_path.clone(),
                },
                JobSource::Watcher,
                &config,
            ),
        })
        .expect("second submit should deduplicate");

    match (first_submit, second_submit) {
        (
            WorkerEvent::Submitted {
                job_id: first_job_id,
            },
            WorkerEvent::Submitted {
                job_id: second_job_id,
            },
        ) => {
            assert_eq!(first_job_id, second_job_id);
        }

        (first, second) => panic!("expected Submitted events, got {first:?} and {second:?}"),
    }

    match service
        .handle(WorkerCommand::QueryPendingLen)
        .expect("pending query should succeed")
    {
        WorkerEvent::PendingLen { pending } => assert_eq!(pending, 1),
        other => panic!("expected PendingLen event, got {other:?}"),
    }
}

#[test]
fn service_exposes_yara_runtime_status() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let generic_dir = rules_root.join("generic");
    fs::create_dir_all(&generic_dir).expect("create rules directory");
    fs::write(
        generic_dir.join("ok.yar"),
        r#"
rule OkRule
{
    condition:
        true
}
"#,
    )
    .expect("write yara rule");

    let mut config = AppConfig::default();
    config.rules.path = rules_root;

    let mut service = ScanWorkerService::new(config, None);

    match service
        .handle(WorkerCommand::QueryYaraStatus)
        .expect("yara status query should succeed")
    {
        WorkerEvent::YaraStatus { status } => {
            assert!(status.enabled);
            assert_eq!(
                status.state,
                crate::runtime::yara_runtime::YaraRuntimeState::Loaded
            );
            assert_eq!(status.compile_attempts, 1);
            assert!(status.files_tracked >= 1);
            assert!(status.last_error.is_none());
        }
        other => panic!("expected YaraStatus event, got {other:?}"),
    }
}

#[test]
fn service_keeps_stale_yara_engine_status_after_failed_reload() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let generic_dir = rules_root.join("generic");
    fs::create_dir_all(&generic_dir).expect("create rules directory");
    let rule_path = generic_dir.join("ok.yar");

    fs::write(
        &rule_path,
        r#"
rule OkRule
{
    condition:
        true
}
"#,
    )
    .expect("write yara rule");

    let mut config = AppConfig::default();
    config.rules.path = rules_root;

    let mut service = ScanWorkerService::new(config, None);

    let first_status = match service
        .handle(WorkerCommand::QueryYaraStatus)
        .expect("initial yara status query should succeed")
    {
        WorkerEvent::YaraStatus { status } => status,
        other => panic!("expected YaraStatus event, got {other:?}"),
    };

    assert_eq!(
        first_status.state,
        crate::runtime::yara_runtime::YaraRuntimeState::Loaded
    );

    fs::write(
        &rule_path,
        r#"
rule BrokenRule
{
    strings:
        $a = "abc"
}
"#,
    )
    .expect("write broken yara rule");

    match service
        .handle(WorkerCommand::QueryYaraStatus)
        .expect("stale yara status query should succeed")
    {
        WorkerEvent::YaraStatus { status } => {
            assert!(status.enabled);
            assert_eq!(
                status.state,
                crate::runtime::yara_runtime::YaraRuntimeState::Stale
            );
            assert_eq!(status.compile_attempts, 2);
            assert!(status.last_error.as_deref().is_some());
        }
        other => panic!("expected YaraStatus event, got {other:?}"),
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
