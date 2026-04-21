// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::api::{
    self, AppConfig, NewStoredDaemonEvent, NewStoredDaemonJob, StoredDaemonEventKind,
    StoredDaemonEventSource, StoredDaemonJobSource, StoredDaemonJobStatus,
};
use tempfile::tempdir;

#[test]
fn persists_and_lists_recent_daemon_events() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let first_event = NewStoredDaemonEvent {
        kind: StoredDaemonEventKind::Submitted,
        observed_at: crate::domain::UtcTimestamp::now(),
        job_id: Some(1),
        source: Some(StoredDaemonEventSource::Cli),
        request_json: Some(String::from(
            "{\"request_type\":\"file\",\"path\":\"/tmp/a.bin\"}",
        )),
        detail: None,
    };
    api::append_daemon_event(&first_event, &config).expect("append first daemon event");

    let second_event = NewStoredDaemonEvent {
        kind: StoredDaemonEventKind::Finished,
        observed_at: crate::domain::UtcTimestamp::now(),
        job_id: Some(1),
        source: Some(StoredDaemonEventSource::Cli),
        request_json: Some(String::from(
            "{\"request_type\":\"file\",\"path\":\"/tmp/a.bin\"}",
        )),
        detail: Some(String::from("ok")),
    };
    api::append_daemon_event(&second_event, &config).expect("append second daemon event");

    let recent = api::list_recent_daemon_events(1, &config).expect("list daemon events");
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].kind, StoredDaemonEventKind::Finished);
    assert_eq!(recent[0].job_id, Some(1));
    assert_eq!(recent[0].source, Some(StoredDaemonEventSource::Cli));
    assert_eq!(recent[0].detail.as_deref(), Some("ok"));

    let all_recent = api::list_recent_daemon_events(10, &config).expect("list all daemon events");
    assert_eq!(all_recent.len(), 2);
    assert_eq!(all_recent[0].kind, StoredDaemonEventKind::Finished);
    assert_eq!(all_recent[1].kind, StoredDaemonEventKind::Submitted);
}

#[test]
fn persists_actions_dispatched_daemon_event_kind() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    api::append_daemon_event(
        &NewStoredDaemonEvent {
            kind: StoredDaemonEventKind::ActionsDispatched,
            observed_at: crate::domain::UtcTimestamp::now(),
            job_id: Some(7),
            source: Some(StoredDaemonEventSource::DaemonApi),
            request_json: Some(String::from(
                "{\"request_type\":\"file\",\"path\":\"/tmp/malicious.bin\"}",
            )),
            detail: Some(String::from("{\"dry_run\":true,\"planned_actions\":2}")),
        },
        &config,
    )
    .expect("append actions-dispatched daemon event");

    let recent = api::list_recent_daemon_events(10, &config).expect("list daemon events");
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].kind, StoredDaemonEventKind::ActionsDispatched);
    assert_eq!(
        recent[0].detail.as_deref(),
        Some("{\"dry_run\":true,\"planned_actions\":2}")
    );
}

#[test]
fn prunes_daemon_events_when_retention_limit_is_reached() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.daemon_events_max_records = 3;
    config.daemon.daemon_events_prune_interval = 1;

    for index in 0..5_u64 {
        let event = NewStoredDaemonEvent {
            kind: if index % 2 == 0 {
                StoredDaemonEventKind::Submitted
            } else {
                StoredDaemonEventKind::Finished
            },
            observed_at: crate::domain::UtcTimestamp::now(),
            job_id: Some(index + 1),
            source: Some(StoredDaemonEventSource::Cli),
            request_json: Some(format!(
                "{{\"request_type\":\"file\",\"path\":\"/tmp/{index}.bin\"}}"
            )),
            detail: Some(format!("event-{index}")),
        };
        api::append_daemon_event(&event, &config).expect("append daemon event");
    }

    let recent = api::list_recent_daemon_events(10, &config).expect("list daemon events");
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0].job_id, Some(5));
    assert_eq!(recent[1].job_id, Some(4));
    assert_eq!(recent[2].job_id, Some(3));
}

#[test]
fn paginates_daemon_events_with_before_id_cursor() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    for job_id in 1..=4_u64 {
        let event = NewStoredDaemonEvent {
            kind: StoredDaemonEventKind::Finished,
            observed_at: crate::domain::UtcTimestamp::now(),
            job_id: Some(job_id),
            source: Some(StoredDaemonEventSource::Cli),
            request_json: Some(format!(
                "{{\"request_type\":\"file\",\"path\":\"/tmp/{job_id}.bin\"}}"
            )),
            detail: None,
        };
        api::append_daemon_event(&event, &config).expect("append daemon event");
    }

    let all = api::list_recent_daemon_events(10, &config).expect("list all daemon events");
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].job_id, Some(4));
    assert_eq!(all[1].job_id, Some(3));

    let next_page = api::list_recent_daemon_events_window(
        10,
        Some(u64::try_from(all[1].id).expect("cursor id should be positive")),
        &config,
    )
    .expect("list daemon events page");
    assert_eq!(next_page.len(), 2);
    assert_eq!(next_page[0].job_id, Some(2));
    assert_eq!(next_page[1].job_id, Some(1));
}

#[test]
fn upserts_and_lists_recent_daemon_jobs() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.recent_jobs_limit = 16;

    let submitted_at = crate::domain::UtcTimestamp::now();

    api::upsert_daemon_job(
        &NewStoredDaemonJob {
            session_id: String::from("session-a"),
            job_id: 42,
            status: StoredDaemonJobStatus::Queued,
            source: Some(StoredDaemonJobSource::Watcher),
            request_json: Some(String::from(
                "{\"request_type\":\"file\",\"path\":\"/tmp/a.bin\"}",
            )),
            submitted_at: submitted_at.clone(),
            updated_at: submitted_at.clone(),
            detail: None,
        },
        &config,
    )
    .expect("insert daemon job");

    api::upsert_daemon_job(
        &NewStoredDaemonJob {
            session_id: String::from("session-a"),
            job_id: 42,
            status: StoredDaemonJobStatus::Finished,
            source: Some(StoredDaemonJobSource::Watcher),
            request_json: None,
            submitted_at: submitted_at.clone(),
            updated_at: crate::domain::UtcTimestamp::now(),
            detail: Some(String::from("completed")),
        },
        &config,
    )
    .expect("update daemon job");

    let jobs = api::list_recent_daemon_jobs(10, &config).expect("list daemon jobs");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].job_id, 42);
    assert_eq!(jobs[0].status, StoredDaemonJobStatus::Finished);
    assert_eq!(jobs[0].source, Some(StoredDaemonJobSource::Watcher));
    assert_eq!(
        jobs[0].request_json.as_deref(),
        Some("{\"request_type\":\"file\",\"path\":\"/tmp/a.bin\"}")
    );
    assert_eq!(jobs[0].detail.as_deref(), Some("completed"));
}

#[test]
fn prunes_daemon_jobs_to_recent_jobs_limit() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.recent_jobs_limit = 2;

    for job_id in 1..=4_u64 {
        api::upsert_daemon_job(
            &NewStoredDaemonJob {
                session_id: String::from("session-a"),
                job_id,
                status: StoredDaemonJobStatus::Finished,
                source: Some(StoredDaemonJobSource::Cli),
                request_json: Some(format!(
                    "{{\"request_type\":\"file\",\"path\":\"/tmp/{job_id}.bin\"}}"
                )),
                submitted_at: crate::domain::UtcTimestamp::now(),
                updated_at: crate::domain::UtcTimestamp::now(),
                detail: None,
            },
            &config,
        )
        .expect("upsert daemon job");
    }

    let jobs = api::list_recent_daemon_jobs(10, &config).expect("list daemon jobs");
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].job_id, 3);
    assert_eq!(jobs[1].job_id, 4);
}

#[test]
fn paginates_daemon_jobs_with_before_id_cursor() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.recent_jobs_limit = 16;

    for job_id in 1..=4_u64 {
        api::upsert_daemon_job(
            &NewStoredDaemonJob {
                session_id: String::from("session-a"),
                job_id,
                status: StoredDaemonJobStatus::Finished,
                source: Some(StoredDaemonJobSource::Cli),
                request_json: Some(format!(
                    "{{\"request_type\":\"file\",\"path\":\"/tmp/{job_id}.bin\"}}"
                )),
                submitted_at: crate::domain::UtcTimestamp::now(),
                updated_at: crate::domain::UtcTimestamp::now(),
                detail: None,
            },
            &config,
        )
        .expect("upsert daemon job");
    }

    let all = api::list_recent_daemon_jobs(10, &config).expect("list daemon jobs");
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].job_id, 1);
    assert_eq!(all[3].job_id, 4);

    let next_page = api::list_recent_daemon_jobs_window(
        10,
        Some(u64::try_from(all[2].id).expect("cursor id should be positive")),
        &config,
    )
    .expect("list daemon jobs page");
    assert_eq!(next_page.len(), 2);
    assert_eq!(next_page[0].job_id, 1);
    assert_eq!(next_page[1].job_id, 2);
}

#[test]
fn marks_stale_in_flight_jobs_as_failed_for_previous_sessions() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.recent_jobs_limit = 16;

    for (job_id, status) in [
        (1_u64, StoredDaemonJobStatus::Queued),
        (2_u64, StoredDaemonJobStatus::Running),
        (3_u64, StoredDaemonJobStatus::Finished),
    ] {
        api::upsert_daemon_job(
            &NewStoredDaemonJob {
                session_id: String::from("session-old"),
                job_id,
                status,
                source: Some(StoredDaemonJobSource::Cli),
                request_json: Some(format!(
                    "{{\"request_type\":\"file\",\"path\":\"/tmp/{job_id}.bin\"}}"
                )),
                submitted_at: crate::domain::UtcTimestamp::now(),
                updated_at: crate::domain::UtcTimestamp::now(),
                detail: None,
            },
            &config,
        )
        .expect("upsert old session job");
    }

    api::upsert_daemon_job(
        &NewStoredDaemonJob {
            session_id: String::from("session-new"),
            job_id: 4,
            status: StoredDaemonJobStatus::Queued,
            source: Some(StoredDaemonJobSource::Watcher),
            request_json: Some(String::from(
                "{\"request_type\":\"file\",\"path\":\"/tmp/new.bin\"}",
            )),
            submitted_at: crate::domain::UtcTimestamp::now(),
            updated_at: crate::domain::UtcTimestamp::now(),
            detail: None,
        },
        &config,
    )
    .expect("upsert current session job");

    let updated = api::mark_stale_daemon_jobs_as_failed(
        "session-new",
        "daemon restarted before completion",
        &config,
    )
    .expect("mark stale jobs");
    assert_eq!(updated, 2);

    let jobs = api::list_recent_daemon_jobs(16, &config).expect("list daemon jobs");
    let old_queued = jobs
        .iter()
        .find(|job| job.session_id == "session-old" && job.job_id == 1)
        .expect("old queued job should exist");
    assert_eq!(old_queued.status, StoredDaemonJobStatus::Failed);
    assert_eq!(
        old_queued.detail.as_deref(),
        Some("daemon restarted before completion")
    );

    let old_running = jobs
        .iter()
        .find(|job| job.session_id == "session-old" && job.job_id == 2)
        .expect("old running job should exist");
    assert_eq!(old_running.status, StoredDaemonJobStatus::Failed);

    let old_finished = jobs
        .iter()
        .find(|job| job.session_id == "session-old" && job.job_id == 3)
        .expect("old finished job should exist");
    assert_eq!(old_finished.status, StoredDaemonJobStatus::Finished);

    let current_queued = jobs
        .iter()
        .find(|job| job.session_id == "session-new" && job.job_id == 4)
        .expect("current queued job should exist");
    assert_eq!(current_queued.status, StoredDaemonJobStatus::Queued);
}
