// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::runtime::{
    queue::{JobEventKind, JobLifecycleEvent},
    service::{RecentEventEntry, RecentJobEntry},
};
use claw_app::api::{JobId, JobSource, JobStatus, JobSummary, ScanRequestOwned};
use claw_store::api::{
    StoredDaemonEvent, StoredDaemonEventKind, StoredDaemonEventSource, StoredDaemonJob,
    StoredDaemonJobSource, StoredDaemonJobStatus,
};

pub(super) fn from_stored_event(event: StoredDaemonEvent) -> RecentEventEntry {
    RecentEventEntry {
        cursor_id: u64::try_from(event.id).ok(),
        event: JobLifecycleEvent {
            kind: runtime_kind(event.kind),
            observed_at: event.observed_at,
            job_id: event.job_id.map(JobId),
            source: event.source.map(runtime_source),
            request: event
                .request_json
                .as_deref()
                .and_then(|request| serde_json::from_str::<ScanRequestOwned>(request).ok()),
            detail: event.detail,
        },
    }
}

pub(super) fn from_stored_job(job: StoredDaemonJob) -> Option<RecentJobEntry> {
    let request = job
        .request_json
        .as_deref()
        .and_then(|value| serde_json::from_str::<ScanRequestOwned>(value).ok())?;

    Some(RecentJobEntry {
        cursor_id: u64::try_from(job.id).ok(),
        summary: JobSummary {
            job_id: JobId(job.job_id),
            status: runtime_job_status(job.status),
            request,
            source: job
                .source
                .map(runtime_job_source)
                .unwrap_or(JobSource::DaemonApi),
            submitted_at: job.submitted_at,
        },
    })
}

pub(super) fn store_kind(kind: JobEventKind) -> StoredDaemonEventKind {
    match kind {
        JobEventKind::Submitted => StoredDaemonEventKind::Submitted,
        JobEventKind::Deduplicated => StoredDaemonEventKind::Deduplicated,
        JobEventKind::QueueFull => StoredDaemonEventKind::QueueFull,
        JobEventKind::Cancelled => StoredDaemonEventKind::Cancelled,
        JobEventKind::Started => StoredDaemonEventKind::Started,
        JobEventKind::ActionsDispatched => StoredDaemonEventKind::ActionsDispatched,
        JobEventKind::Finished => StoredDaemonEventKind::Finished,
        JobEventKind::Failed => StoredDaemonEventKind::Failed,
    }
}

pub(super) fn runtime_kind(kind: StoredDaemonEventKind) -> JobEventKind {
    match kind {
        StoredDaemonEventKind::Submitted => JobEventKind::Submitted,
        StoredDaemonEventKind::Deduplicated => JobEventKind::Deduplicated,
        StoredDaemonEventKind::QueueFull => JobEventKind::QueueFull,
        StoredDaemonEventKind::Cancelled => JobEventKind::Cancelled,
        StoredDaemonEventKind::Started => JobEventKind::Started,
        StoredDaemonEventKind::ActionsDispatched => JobEventKind::ActionsDispatched,
        StoredDaemonEventKind::Finished => JobEventKind::Finished,
        StoredDaemonEventKind::Failed => JobEventKind::Failed,
    }
}

pub(super) fn store_source(source: JobSource) -> StoredDaemonEventSource {
    match source {
        JobSource::Cli => StoredDaemonEventSource::Cli,
        JobSource::Watcher => StoredDaemonEventSource::Watcher,
        JobSource::DaemonApi => StoredDaemonEventSource::DaemonApi,
    }
}

pub(super) fn runtime_source(source: StoredDaemonEventSource) -> JobSource {
    match source {
        StoredDaemonEventSource::Cli => JobSource::Cli,
        StoredDaemonEventSource::Watcher => JobSource::Watcher,
        StoredDaemonEventSource::DaemonApi => JobSource::DaemonApi,
    }
}

pub(super) fn job_status_for_event(kind: JobEventKind) -> Option<JobStatus> {
    match kind {
        JobEventKind::Submitted => Some(JobStatus::Queued),
        JobEventKind::Started => Some(JobStatus::Running),
        JobEventKind::Finished => Some(JobStatus::Finished),
        JobEventKind::Failed => Some(JobStatus::Failed),
        JobEventKind::Cancelled => Some(JobStatus::Cancelled),
        JobEventKind::Deduplicated | JobEventKind::QueueFull | JobEventKind::ActionsDispatched => {
            None
        }
    }
}

pub(super) fn store_job_status(status: JobStatus) -> StoredDaemonJobStatus {
    match status {
        JobStatus::Queued => StoredDaemonJobStatus::Queued,
        JobStatus::Running => StoredDaemonJobStatus::Running,
        JobStatus::Finished => StoredDaemonJobStatus::Finished,
        JobStatus::Failed => StoredDaemonJobStatus::Failed,
        JobStatus::Cancelled => StoredDaemonJobStatus::Cancelled,
    }
}

pub(super) fn runtime_job_status(status: StoredDaemonJobStatus) -> JobStatus {
    match status {
        StoredDaemonJobStatus::Queued => JobStatus::Queued,
        StoredDaemonJobStatus::Running => JobStatus::Running,
        StoredDaemonJobStatus::Finished => JobStatus::Finished,
        StoredDaemonJobStatus::Failed => JobStatus::Failed,
        StoredDaemonJobStatus::Cancelled => JobStatus::Cancelled,
    }
}

pub(super) fn store_job_source(source: JobSource) -> StoredDaemonJobSource {
    match source {
        JobSource::Cli => StoredDaemonJobSource::Cli,
        JobSource::Watcher => StoredDaemonJobSource::Watcher,
        JobSource::DaemonApi => StoredDaemonJobSource::DaemonApi,
    }
}

pub(super) fn runtime_job_source(source: StoredDaemonJobSource) -> JobSource {
    match source {
        StoredDaemonJobSource::Cli => JobSource::Cli,
        StoredDaemonJobSource::Watcher => JobSource::Watcher,
        StoredDaemonJobSource::DaemonApi => JobSource::DaemonApi,
    }
}
