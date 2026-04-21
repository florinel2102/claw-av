// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::fixture_path;
use crate::runtime::{queue::EnqueueOutcome, submission::ScanJobSubmission, worker::ScanWorker};
use claw_scanner::{
    api::AppConfig,
    domain::Verdict,
    runtime::{JobResult, JobSource, JobStatus, ScanRequestOwned},
};
use std::{fs, path::PathBuf};
use tempfile::tempdir;

#[test]
fn worker_ticks_jobs_and_drains_finished_records_in_submission_order() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let missing_path = temp_dir.path().join("missing.bin");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    let mut worker = ScanWorker::new(config.clone(), None);
    let first_enqueue = worker
        .submit(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &config,
        ))
        .expect("submit should succeed");
    let first_job = submitted_job_id(first_enqueue);
    let second_enqueue = worker
        .submit(submission(
            ScanRequestOwned::File {
                path: missing_path.clone(),
            },
            JobSource::Watcher,
            &config,
        ))
        .expect("submit should succeed");
    let second_job = submitted_job_id(second_enqueue);

    assert_eq!(worker.pending_len(), 2);
    assert_eq!(worker.status(first_job), Some(JobStatus::Queued));
    assert_eq!(worker.status(second_job), Some(JobStatus::Queued));

    let first_record = worker
        .tick()
        .expect("worker tick should succeed")
        .expect("first queued job should run");
    let second_record = worker
        .tick()
        .expect("worker tick should succeed")
        .expect("second queued job should run");

    assert_eq!(first_record.job_id, first_job);
    assert_eq!(first_record.status, JobStatus::Finished);
    assert_eq!(second_record.job_id, second_job);
    assert_eq!(second_record.status, JobStatus::Failed);
    assert_eq!(worker.pending_len(), 0);

    let finished = worker.drain_finished();
    assert_eq!(finished.len(), 2);
    assert_eq!(finished[0].job_id, first_job);
    assert_eq!(finished[0].status, JobStatus::Finished);
    assert_eq!(finished[1].job_id, second_job);
    assert_eq!(finished[1].status, JobStatus::Failed);
    assert!(worker.drain_finished().is_empty());

    match worker
        .result(first_job)
        .expect("finished result should exist")
    {
        JobResult::File(report) => {
            assert_eq!(report.verdict, Verdict::Clean);
        }
        other => panic!("expected file result, got {other:?}"),
    }

    let failure = worker
        .failure(second_job)
        .expect("failed result should persist message");
    assert!(failure.contains("file not found"));
    assert!(failure.contains("missing.bin"));

    let recent = worker.recent_jobs();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].job_id, first_job);
    assert_eq!(recent[0].source, JobSource::Cli);
    assert_eq!(recent[1].job_id, second_job);
    assert_eq!(recent[1].source, JobSource::Watcher);
}

#[test]
fn worker_reports_idle_state_when_queue_is_empty() {
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let mut worker = ScanWorker::new(config.clone(), None);

    assert!(worker.tick().expect("idle tick should succeed").is_none());
    assert!(worker.drain_finished().is_empty());
}

#[test]
fn worker_cancels_pending_jobs_and_reports_cancellation() {
    let sample_path = fixture_path("safe/hello.txt");
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    let mut worker = ScanWorker::new(config.clone(), None);

    let cancelled_enqueue = worker
        .submit(submission(
            ScanRequestOwned::File {
                path: sample_path.clone(),
            },
            JobSource::Cli,
            &config,
        ))
        .expect("submit should succeed");
    let cancelled_job = submitted_job_id(cancelled_enqueue);
    let runnable_enqueue = worker
        .submit(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::DaemonApi,
            &config,
        ))
        .expect("submit should succeed");
    let runnable_job = submitted_job_id(runnable_enqueue);

    let cancelled = worker
        .cancel(cancelled_job)
        .expect("queued job should be cancellable");

    assert_eq!(cancelled.job_id, cancelled_job);
    assert_eq!(cancelled.status, JobStatus::Cancelled);
    assert_eq!(worker.status(cancelled_job), Some(JobStatus::Cancelled));
    assert_eq!(worker.pending_len(), 1);

    let executed = worker
        .tick()
        .expect("worker tick should succeed")
        .expect("remaining job should run");
    assert_eq!(executed.job_id, runnable_job);
    assert_eq!(executed.status, JobStatus::Finished);

    let finished = worker.drain_finished();
    assert_eq!(finished.len(), 2);
    assert_eq!(finished[0].job_id, cancelled_job);
    assert_eq!(finished[0].status, JobStatus::Cancelled);
    assert_eq!(finished[1].job_id, runnable_job);
    assert_eq!(finished[1].status, JobStatus::Finished);
}

#[test]
fn worker_exposes_capacity_limits() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.daemon.max_queue_depth = 1;
    config.daemon.recent_jobs_limit = 2;
    let mut worker = ScanWorker::new(config.clone(), None);

    let enqueue_outcome = worker
        .submit(submission(
            ScanRequestOwned::File { path: sample_path },
            JobSource::Cli,
            &config,
        ))
        .expect("first submit should succeed");
    let job_id = submitted_job_id(enqueue_outcome);
    let error = worker
        .submit(submission(
            ScanRequestOwned::File {
                path: fixture_path("safe/hello.txt"),
            },
            JobSource::Watcher,
            &config,
        ))
        .expect_err("second submit should hit queue limit");

    assert!(matches!(
        error,
        crate::runtime::queue::EnqueueError::QueueFull { max_depth: 1 }
    ));
    assert_eq!(worker.pending_len(), 1);
    assert_eq!(worker.max_queue_depth(), 1);
    assert_eq!(worker.remaining_capacity(), 0);
    assert_eq!(worker.pending_jobs().len(), 1);
    assert_eq!(worker.pending_jobs()[0].job_id, job_id);
}

#[test]
fn worker_reuses_cached_ioc_database_for_matching_ioc_path() {
    let sample_path = fixture_path("safe/abc.bin");
    let temp_dir = tempdir().expect("temporary directory");
    let ioc_path = temp_dir.path().join("known_bad_sha256.txt");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");

    fs::copy(fixture_path("iocs/known_bad_sha256.txt"), &ioc_path).expect("copy ioc fixture");
    let mut worker = ScanWorker::new(config.clone(), None);

    let first_job = submitted_job_id(
        worker
            .submit(submission_with_ioc_path(
                ScanRequestOwned::File {
                    path: sample_path.clone(),
                },
                JobSource::Cli,
                &config,
                Some(ioc_path.clone()),
            ))
            .expect("first submit should succeed"),
    );

    let first_record = worker
        .tick()
        .expect("first tick should succeed")
        .expect("first job should run");
    assert_eq!(first_record.job_id, first_job);
    assert_eq!(first_record.status, JobStatus::Finished);

    fs::remove_file(&ioc_path).expect("remove ioc fixture after first load");

    let second_job = submitted_job_id(
        worker
            .submit(submission_with_ioc_path(
                ScanRequestOwned::File { path: sample_path },
                JobSource::Cli,
                &config,
                Some(ioc_path),
            ))
            .expect("second submit should succeed"),
    );

    let second_record = worker
        .tick()
        .expect("second tick should succeed")
        .expect("second job should run");
    assert_eq!(second_record.job_id, second_job);
    assert_eq!(second_record.status, JobStatus::Finished);

    let first_result = worker.result(first_job).expect("first result should exist");
    let second_result = worker
        .result(second_job)
        .expect("second result should exist");

    match first_result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Malicious),
        other => panic!("expected file result for first job, got {other:?}"),
    }
    match second_result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Malicious),
        other => panic!("expected file result for second job, got {other:?}"),
    }
}

fn submission(
    request: ScanRequestOwned,
    source: JobSource,
    config: &AppConfig,
) -> ScanJobSubmission {
    submission_with_ioc_path(request, source, config, None)
}

fn submission_with_ioc_path(
    request: ScanRequestOwned,
    source: JobSource,
    config: &AppConfig,
    ioc_path: Option<PathBuf>,
) -> ScanJobSubmission {
    ScanJobSubmission {
        request,
        source,
        config: config.clone(),
        ioc_path,
    }
}

fn submitted_job_id(outcome: EnqueueOutcome) -> claw_scanner::runtime::JobId {
    match outcome {
        EnqueueOutcome::Enqueued(job_id) | EnqueueOutcome::Deduplicated(job_id) => job_id,
    }
}
