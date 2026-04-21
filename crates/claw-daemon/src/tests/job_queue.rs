// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::fixture_path;
use crate::runtime::{
    queue::{EnqueueOutcome, InMemoryJobQueue, JobEventKind},
    submission::ScanJobSubmission,
};
use claw_scanner::{
    api::AppConfig,
    domain::Verdict,
    runtime::{JobId, JobResult, JobSource, JobStatus, ScanRequestOwned},
};
use tempfile::tempdir;

#[test]
fn executes_queued_file_job_and_stores_finished_result() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut queue = InMemoryJobQueue::default();
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let enqueue_outcome = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &config,
        ))
        .expect("enqueue should succeed");
    let job_id = submitted_job_id(enqueue_outcome);

    assert_eq!(queue.pending_len(), 1);
    assert_eq!(queue.status(job_id), Some(JobStatus::Queued));

    let record = queue
        .run_next()
        .expect("queue execution should succeed")
        .expect("queued job should run");

    assert_eq!(record.job_id, job_id);
    assert_eq!(record.status, JobStatus::Finished);
    assert_eq!(queue.pending_len(), 0);
    assert_eq!(queue.status(job_id), Some(JobStatus::Finished));

    let result = queue.result(job_id).expect("finished result should exist");
    match result {
        JobResult::File(report) => {
            assert_eq!(
                report.file.path,
                std::fs::canonicalize(&sample_path).expect("canonical")
            );
            assert_eq!(report.verdict, Verdict::Clean);
        }
        other => panic!("expected file result, got {other:?}"),
    }
}

#[test]
fn repeated_daemon_scans_attach_history_comparison() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut queue = InMemoryJobQueue::default();
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    let first_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &config,
        ))
        .expect("first enqueue should succeed");
    let first_job = submitted_job_id(first_enqueue);

    queue
        .run_next()
        .expect("first run should succeed")
        .expect("first job should run");

    match queue
        .result(first_job)
        .expect("first job result should be available")
    {
        JobResult::File(report) => assert!(report.comparison.is_none()),
        other => panic!("expected file result, got {other:?}"),
    }

    let second_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Cli,
            &config,
        ))
        .expect("second enqueue should succeed");
    let second_job = submitted_job_id(second_enqueue);

    queue
        .run_next()
        .expect("second run should succeed")
        .expect("second job should run");

    match queue
        .result(second_job)
        .expect("second job result should be available")
    {
        JobResult::File(report) => {
            let comparison = report
                .comparison
                .as_ref()
                .expect("second daemon scan should attach history comparison");
            assert_eq!(comparison.previous_score, report.total_score);
            assert!(!comparison.verdict_changed);
            assert!(!comparison.new_path_observation);
        }
        other => panic!("expected file result, got {other:?}"),
    }
}

#[test]
fn marks_failed_jobs_and_persists_failure_message() {
    let temp_dir = tempdir().expect("temporary directory");
    let missing_path = temp_dir.path().join("missing.bin");
    let mut queue = InMemoryJobQueue::default();
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let enqueue_outcome = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: missing_path.clone(),
            },
            JobSource::DaemonApi,
            &config,
        ))
        .expect("enqueue should succeed");
    let job_id = submitted_job_id(enqueue_outcome);

    let record = queue
        .run_next()
        .expect("queue execution should not abort")
        .expect("queued job should run");

    assert_eq!(record.job_id, job_id);
    assert_eq!(record.status, JobStatus::Failed);
    assert_eq!(queue.status(job_id), Some(JobStatus::Failed));
    assert!(queue.result(job_id).is_none());
    let failure = queue.failure(job_id).expect("failure message should exist");
    assert!(failure.contains("file not found"));
    assert!(failure.contains("missing.bin"));
}

#[test]
fn cancels_pending_jobs_before_execution() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut queue = InMemoryJobQueue::default();
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let first_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &config,
        ))
        .expect("enqueue should succeed");
    let first_job = submitted_job_id(first_enqueue);
    let second_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Watcher,
            &config,
        ))
        .expect("enqueue should succeed");
    let second_job = submitted_job_id(second_enqueue);

    let cancelled = queue
        .cancel(first_job)
        .expect("pending job should be cancellable");

    assert_eq!(cancelled.job_id, first_job);
    assert_eq!(cancelled.status, JobStatus::Cancelled);
    assert_eq!(queue.status(first_job), Some(JobStatus::Cancelled));
    assert_eq!(queue.pending_len(), 1);
    assert!(queue.result(first_job).is_none());
    assert!(queue.failure(first_job).is_none());

    let executed = queue
        .run_next()
        .expect("queue execution should succeed")
        .expect("remaining queued job should run");

    assert_eq!(executed.job_id, second_job);
    assert_eq!(executed.status, JobStatus::Finished);
    assert!(queue.run_next().expect("idle run should succeed").is_none());

    let recent = queue.recent_jobs();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].job_id, first_job);
    assert_eq!(recent[0].status, JobStatus::Cancelled);
    assert_eq!(recent[0].source, JobSource::Cli);
    assert_eq!(recent[1].job_id, second_job);
    assert_eq!(recent[1].status, JobStatus::Finished);
    assert_eq!(recent[1].source, JobSource::Watcher);
}

#[test]
fn rejects_new_jobs_when_queue_is_full() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut queue = InMemoryJobQueue::with_limits(1, 4);

    let first_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &AppConfig::default(),
        ))
        .expect("first enqueue should succeed");
    let first_job = submitted_job_id(first_enqueue);

    let error = queue
        .enqueue(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Watcher,
            &AppConfig::default(),
        ))
        .expect_err("second enqueue should be rejected");

    assert!(matches!(
        error,
        crate::runtime::queue::EnqueueError::QueueFull { max_depth: 1 }
    ));
    assert_eq!(queue.pending_len(), 1);
    assert_eq!(queue.remaining_capacity(), 0);
    assert_eq!(queue.max_queue_depth(), 1);
    assert_eq!(queue.status(first_job), Some(JobStatus::Queued));
}

#[test]
fn pending_jobs_include_submission_metadata() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut queue = InMemoryJobQueue::with_limits(4, 4);

    let first_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &AppConfig::default(),
        ))
        .expect("enqueue should succeed");
    let first_job = submitted_job_id(first_enqueue);
    let second_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Watcher,
            &AppConfig::default(),
        ))
        .expect("enqueue should succeed");
    let second_job = submitted_job_id(second_enqueue);

    let pending = queue.pending_jobs();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].job_id, first_job);
    assert_eq!(pending[0].status, JobStatus::Queued);
    assert_eq!(pending[0].source, JobSource::Cli);
    assert_eq!(pending[1].job_id, second_job);
    assert_eq!(pending[1].status, JobStatus::Queued);
    assert_eq!(pending[1].source, JobSource::Watcher);
    assert!(!pending[0].submitted_at.as_str().is_empty());
    assert!(!pending[1].submitted_at.as_str().is_empty());
}

#[test]
fn deduplicates_active_watcher_jobs_for_same_path() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut queue = InMemoryJobQueue::with_limits(4, 4);

    let first_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Watcher,
            &AppConfig::default(),
        ))
        .expect("first watcher enqueue should succeed");

    let second_job = queue
        .enqueue(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Watcher,
            &AppConfig::default(),
        ))
        .expect("second watcher enqueue should deduplicate");

    assert_eq!(first_enqueue, EnqueueOutcome::Enqueued(JobId(1)));
    assert_eq!(second_job, EnqueueOutcome::Deduplicated(JobId(1)));

    assert_eq!(queue.pending_len(), 1);
    assert_eq!(queue.pending_jobs().len(), 1);
}

#[test]
fn allows_new_watcher_job_after_previous_one_finishes() {
    let sample_path = fixture_path("safe/hello.txt");

    let mut queue = InMemoryJobQueue::with_limits(4, 4);
    let mut config = AppConfig::default();

    config.yara.enabled = false;

    let first_enqueue = queue
        .enqueue(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Watcher,
            &config,
        ))
        .expect("first watcher enqueue should succeed");

    let first_job = submitted_job_id(first_enqueue);

    let record = queue
        .run_next()
        .expect("queue execution should succeed")
        .expect("queued watcher job should run");

    assert_eq!(record.job_id, first_job);

    let second_job = queue
        .enqueue(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Watcher,
            &config,
        ))
        .expect("second watcher enqueue should succeed after release");

    assert_eq!(second_job, EnqueueOutcome::Enqueued(JobId(2)));
    assert_eq!(queue.pending_len(), 1);
}

#[test]
fn emits_actions_dispatched_event_for_actionable_scan_results() {
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let temp_dir = tempdir().expect("temporary directory");

    let mut queue = InMemoryJobQueue::with_limits(4, 4);
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.actions.dry_run = true;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    let enqueue_outcome = queue
        .enqueue(ScanJobSubmission {
            request: ScanRequestOwned::File { path: sample_path },
            source: JobSource::DaemonApi,
            config: config.clone(),
            ioc_path: Some(ioc_path),
        })
        .expect("enqueue should succeed");
    let job_id = submitted_job_id(enqueue_outcome);

    queue
        .run_next()
        .expect("queue execution should succeed")
        .expect("queued job should run");

    let events = queue.recent_events(4);
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].kind, JobEventKind::Finished);
    assert_eq!(events[1].kind, JobEventKind::ActionsDispatched);
    assert_eq!(events[1].job_id, Some(job_id));
    let detail = events[1]
        .detail
        .as_deref()
        .expect("actions event should include detail payload");
    assert!(detail.contains("dry_run=true"));
    assert!(detail.contains("planned_actions=2"));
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

fn submitted_job_id(outcome: EnqueueOutcome) -> claw_scanner::runtime::JobId {
    match outcome {
        EnqueueOutcome::Enqueued(job_id) | EnqueueOutcome::Deduplicated(job_id) => job_id,
    }
}
