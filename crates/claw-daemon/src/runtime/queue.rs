// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::submission::ScanJobSubmission;
use claw_app::api::{
    DirectoryScanProgress, IocDatabase, JobId, JobResult, JobSource, JobStatus, JobSummary,
    ScanRequestOwned, load_ioc_database, scan_request_with_actions_with_progress,
};
use claw_ipc::{
    IpcJobEventKind, IpcJobLifecycleEvent, IpcJobSource, IpcScanRequest, IpcStreamEnvelope,
    IpcStreamEvent,
};
use claw_scanner::{Result, domain::UtcTimestamp};
use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::sync::broadcast;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobExecutionRecord {
    pub job_id: JobId,
    pub status: JobStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobEventKind {
    Submitted,
    Deduplicated,
    QueueFull,
    Cancelled,
    Started,
    ActionsDispatched,
    Finished,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobLifecycleEvent {
    pub kind: JobEventKind,
    pub observed_at: UtcTimestamp,
    pub job_id: Option<JobId>,
    pub source: Option<JobSource>,
    pub request: Option<ScanRequestOwned>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
struct QueuedScanJob {
    id: JobId,
    submission: ScanJobSubmission,
    submitted_at: UtcTimestamp,
}

#[derive(Debug, Clone)]
struct CachedIocDatabase {
    path: PathBuf,
    database: IocDatabase,
}

impl QueuedScanJob {
    fn summary(&self, status: JobStatus) -> JobSummary {
        JobSummary {
            job_id: self.id,
            status,
            request: self.submission.request.clone(),
            source: self.submission.source,
            submitted_at: self.submitted_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError {
    QueueFull { max_depth: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued(JobId),
    Deduplicated(JobId),
}

#[derive(Debug)]
pub struct InMemoryJobQueue {
    max_queue_depth: usize,
    recent_jobs_limit: usize,
    event_log_limit: usize,
    next_job_id: u64,
    pending: VecDeque<QueuedScanJob>,
    recent: VecDeque<JobSummary>,
    events: VecDeque<JobLifecycleEvent>,
    statuses: BTreeMap<JobId, JobStatus>,
    results: BTreeMap<JobId, JobResult>,
    failures: BTreeMap<JobId, String>,
    event_tx: Option<broadcast::Sender<IpcStreamEnvelope>>,
    next_stream_sequence_id: AtomicU64,
    active_watcher_paths: BTreeMap<String, JobId>,
    watcher_paths_by_job_id: BTreeMap<JobId, String>,
    cached_ioc_database: Option<CachedIocDatabase>,
}

impl Default for InMemoryJobQueue {
    fn default() -> Self {
        Self::with_limits(128, 256)
    }
}

impl InMemoryJobQueue {
    pub fn with_limits(max_queue_depth: usize, recent_jobs_limit: usize) -> Self {
        let event_log_limit = recent_jobs_limit.saturating_mul(8).max(64);
        Self {
            max_queue_depth,
            recent_jobs_limit,
            event_log_limit,
            next_job_id: 0,
            pending: VecDeque::new(),
            recent: VecDeque::new(),
            events: VecDeque::new(),
            statuses: BTreeMap::new(),
            results: BTreeMap::new(),
            failures: BTreeMap::new(),
            event_tx: None,
            next_stream_sequence_id: AtomicU64::new(0),
            active_watcher_paths: BTreeMap::new(),
            watcher_paths_by_job_id: BTreeMap::new(),
            cached_ioc_database: None,
        }
    }

    pub fn set_event_sink(&mut self, event_tx: broadcast::Sender<IpcStreamEnvelope>) {
        self.event_tx = Some(event_tx);
    }

    pub fn enqueue(
        &mut self,
        submission: ScanJobSubmission,
    ) -> std::result::Result<EnqueueOutcome, EnqueueError> {
        let event_source = submission.source;
        let event_request = submission.request.clone();

        if let Some(existing_job_id) = self.find_active_watcher_job(&submission) {
            self.push_event(JobLifecycleEvent {
                kind: JobEventKind::Deduplicated,
                observed_at: UtcTimestamp::now(),
                job_id: Some(existing_job_id),
                source: Some(event_source),
                request: Some(event_request),
                detail: Some(String::from("active watcher job already queued for path")),
            });
            return Ok(EnqueueOutcome::Deduplicated(existing_job_id));
        }

        if self.pending.len() >= self.max_queue_depth {
            self.push_event(JobLifecycleEvent {
                kind: JobEventKind::QueueFull,
                observed_at: UtcTimestamp::now(),
                job_id: None,
                source: Some(event_source),
                request: Some(event_request),
                detail: Some(format!("max_queue_depth={}", self.max_queue_depth)),
            });
            return Err(EnqueueError::QueueFull {
                max_depth: self.max_queue_depth,
            });
        }

        self.next_job_id += 1;
        let job_id = JobId(self.next_job_id);
        self.pending.push_back(QueuedScanJob {
            id: job_id,
            submission,
            submitted_at: UtcTimestamp::now(),
        });
        self.statuses.insert(job_id, JobStatus::Queued);
        self.track_active_watcher_path(job_id);
        self.push_event(JobLifecycleEvent {
            kind: JobEventKind::Submitted,
            observed_at: UtcTimestamp::now(),
            job_id: Some(job_id),
            source: Some(event_source),
            request: Some(event_request),
            detail: None,
        });
        Ok(EnqueueOutcome::Enqueued(job_id))
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn max_queue_depth(&self) -> usize {
        self.max_queue_depth
    }

    pub fn recent_jobs_limit(&self) -> usize {
        self.recent_jobs_limit
    }

    pub fn apply_runtime_limits(&mut self, max_queue_depth: usize, recent_jobs_limit: usize) {
        self.max_queue_depth = max_queue_depth.max(1);
        self.recent_jobs_limit = recent_jobs_limit;
        self.event_log_limit = self.recent_jobs_limit.saturating_mul(8).max(64);

        while self.recent.len() > self.recent_jobs_limit {
            self.recent.pop_front();
        }

        while self.events.len() > self.event_log_limit {
            self.events.pop_front();
        }
    }

    pub fn remaining_capacity(&self) -> usize {
        self.max_queue_depth.saturating_sub(self.pending.len())
    }

    pub fn status(&self, job_id: JobId) -> Option<JobStatus> {
        self.statuses.get(&job_id).copied()
    }

    pub fn result(&self, job_id: JobId) -> Option<&JobResult> {
        self.results.get(&job_id)
    }

    pub fn failure(&self, job_id: JobId) -> Option<&str> {
        self.failures.get(&job_id).map(String::as_str)
    }

    pub fn pending_jobs(&self) -> Vec<JobSummary> {
        self.pending
            .iter()
            .map(|job| job.summary(JobStatus::Queued))
            .collect()
    }

    pub fn recent_jobs(&self) -> Vec<JobSummary> {
        self.recent.iter().cloned().collect()
    }

    pub fn recent_events(&self, limit: usize) -> Vec<JobLifecycleEvent> {
        if limit == 0 {
            return Vec::new();
        }

        self.events
            .iter()
            .rev()
            .take(limit.min(self.events.len()))
            .cloned()
            .collect()
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn events_since(&self, offset: usize) -> Vec<JobLifecycleEvent> {
        if offset >= self.events.len() {
            return Vec::new();
        }

        self.events.iter().skip(offset).cloned().collect()
    }

    pub fn cancel(&mut self, job_id: JobId) -> Option<JobExecutionRecord> {
        let pending_index = self.pending.iter().position(|job| job.id == job_id)?;
        let job = self.pending.remove(pending_index)?;
        self.statuses.insert(job_id, JobStatus::Cancelled);
        self.push_recent(job.summary(JobStatus::Cancelled));
        self.push_event(JobLifecycleEvent {
            kind: JobEventKind::Cancelled,
            observed_at: UtcTimestamp::now(),
            job_id: Some(job_id),
            source: Some(job.submission.source),
            request: Some(job.submission.request.clone()),
            detail: None,
        });
        self.release_watcher_path(job_id);
        Some(JobExecutionRecord {
            job_id,
            status: JobStatus::Cancelled,
        })
    }

    pub fn run_next(&mut self) -> Result<Option<JobExecutionRecord>> {
        let mut progress = |_progress: DirectoryScanProgress| {};
        self.run_next_with_progress(&mut progress)
    }

    pub fn run_next_with_progress<F>(
        &mut self,
        progress: &mut F,
    ) -> Result<Option<JobExecutionRecord>>
    where
        F: FnMut(DirectoryScanProgress),
    {
        let Some(job) = self.pending.pop_front() else {
            return Ok(None);
        };

        self.statuses.insert(job.id, JobStatus::Running);
        self.push_event(JobLifecycleEvent {
            kind: JobEventKind::Started,
            observed_at: UtcTimestamp::now(),
            job_id: Some(job.id),
            source: Some(job.submission.source),
            request: Some(job.submission.request.clone()),
            detail: None,
        });

        let ioc_database = self.load_ioc_database_for_submission(&job.submission)?;

        match scan_request_with_actions_with_progress(
            &job.submission.request,
            ioc_database,
            &job.submission.config,
            progress,
        ) {
            Ok(outcome) => {
                if let Some(summary) = outcome.post_scan_actions {
                    self.push_event(JobLifecycleEvent {
                        kind: JobEventKind::ActionsDispatched,
                        observed_at: UtcTimestamp::now(),
                        job_id: Some(job.id),
                        source: Some(job.submission.source),
                        request: Some(job.submission.request.clone()),
                        detail: Some(summary.daemon_event_detail()),
                    });
                }
                let result = outcome.result;
                self.results.insert(job.id, result);
                self.statuses.insert(job.id, JobStatus::Finished);
                self.push_recent(job.summary(JobStatus::Finished));
                self.push_event(JobLifecycleEvent {
                    kind: JobEventKind::Finished,
                    observed_at: UtcTimestamp::now(),
                    job_id: Some(job.id),
                    source: Some(job.submission.source),
                    request: Some(job.submission.request.clone()),
                    detail: None,
                });
                self.release_watcher_path(job.id);
                Ok(Some(JobExecutionRecord {
                    job_id: job.id,
                    status: JobStatus::Finished,
                }))
            }
            Err(error) => {
                let error_message = error.to_string();
                self.failures.insert(job.id, error_message.clone());
                self.statuses.insert(job.id, JobStatus::Failed);
                self.push_recent(job.summary(JobStatus::Failed));
                self.push_event(JobLifecycleEvent {
                    kind: JobEventKind::Failed,
                    observed_at: UtcTimestamp::now(),
                    job_id: Some(job.id),
                    source: Some(job.submission.source),
                    request: Some(job.submission.request.clone()),
                    detail: Some(error_message),
                });
                self.release_watcher_path(job.id);
                Ok(Some(JobExecutionRecord {
                    job_id: job.id,
                    status: JobStatus::Failed,
                }))
            }
        }
    }

    fn find_active_watcher_job(&self, submission: &ScanJobSubmission) -> Option<JobId> {
        let path = watcher_path_for_submission(submission)?;
        self.active_watcher_paths.get(&path).copied()
    }

    fn track_active_watcher_path(&mut self, job_id: JobId) {
        let Some(job) = self.pending.back() else {
            return;
        };
        let Some(path) = watcher_path_for_submission(&job.submission) else {
            return;
        };

        self.active_watcher_paths.insert(path.clone(), job_id);
        self.watcher_paths_by_job_id.insert(job_id, path);
    }

    fn release_watcher_path(&mut self, job_id: JobId) {
        let Some(path) = self.watcher_paths_by_job_id.remove(&job_id) else {
            return;
        };
        self.active_watcher_paths.remove(&path);
    }

    fn push_recent(&mut self, summary: JobSummary) {
        if self.recent_jobs_limit == 0 {
            return;
        }

        if self.recent.len() == self.recent_jobs_limit {
            self.recent.pop_front();
        }
        self.recent.push_back(summary);
    }

    fn push_event(&mut self, event: JobLifecycleEvent) {
        if self.event_log_limit == 0 {
            return;
        }

        if self.events.len() == self.event_log_limit {
            self.events.pop_front();
        }
        self.emit_stream_event(IpcStreamEvent::JobLifecycle {
            event: job_lifecycle_event_to_ipc(&event),
        });
        self.events.push_back(event);
    }

    pub fn emit_stream_event(&self, event: IpcStreamEvent) {
        let Some(event_tx) = &self.event_tx else {
            return;
        };

        let sequence_id = self.next_stream_sequence_id.fetch_add(1, Ordering::Relaxed) + 1;
        let envelope = IpcStreamEnvelope {
            protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
            sequence_id,
            event,
        };
        let _ = event_tx.send(envelope);
    }

    fn load_ioc_database_for_submission(
        &mut self,
        submission: &ScanJobSubmission,
    ) -> Result<Option<&IocDatabase>> {
        let Some(path) = submission.ioc_path.as_deref() else {
            return Ok(None);
        };

        if self
            .cached_ioc_database
            .as_ref()
            .is_some_and(|cached| cached.path == path)
        {
            return Ok(self
                .cached_ioc_database
                .as_ref()
                .map(|cached| &cached.database));
        }

        let database = load_ioc_database(Path::new(path))?;
        self.cached_ioc_database = Some(CachedIocDatabase {
            path: path.to_path_buf(),
            database,
        });

        Ok(self
            .cached_ioc_database
            .as_ref()
            .map(|cached| &cached.database))
    }
}

fn job_lifecycle_event_to_ipc(value: &JobLifecycleEvent) -> IpcJobLifecycleEvent {
    IpcJobLifecycleEvent {
        cursor_id: None,
        kind: job_event_kind_to_ipc(value.kind),
        observed_at: value.observed_at.clone(),
        job_id: value.job_id.map(|job_id| job_id.0),
        source: value.source.map(job_source_to_ipc),
        request: value.request.clone().map(scan_request_to_ipc),
        detail: value.detail.clone(),
    }
}

fn job_event_kind_to_ipc(value: JobEventKind) -> IpcJobEventKind {
    match value {
        JobEventKind::Submitted => IpcJobEventKind::Submitted,
        JobEventKind::Deduplicated => IpcJobEventKind::Deduplicated,
        JobEventKind::QueueFull => IpcJobEventKind::QueueFull,
        JobEventKind::Cancelled => IpcJobEventKind::Cancelled,
        JobEventKind::Started => IpcJobEventKind::Started,
        JobEventKind::ActionsDispatched => IpcJobEventKind::ActionsDispatched,
        JobEventKind::Finished => IpcJobEventKind::Finished,
        JobEventKind::Failed => IpcJobEventKind::Failed,
    }
}

fn job_source_to_ipc(value: JobSource) -> IpcJobSource {
    match value {
        JobSource::Cli => IpcJobSource::Cli,
        JobSource::Watcher => IpcJobSource::Watcher,
        JobSource::DaemonApi => IpcJobSource::DaemonApi,
    }
}

fn scan_request_to_ipc(value: ScanRequestOwned) -> IpcScanRequest {
    match value {
        ScanRequestOwned::Target { path, recursive } => IpcScanRequest::Target { path, recursive },
        ScanRequestOwned::File { path } => IpcScanRequest::File { path },
        ScanRequestOwned::Directory { path, recursive } => {
            IpcScanRequest::Directory { path, recursive }
        }
    }
}

fn watcher_path_for_submission(submission: &ScanJobSubmission) -> Option<String> {
    if submission.source != JobSource::Watcher {
        return None;
    }

    match &submission.request {
        ScanRequestOwned::Target { path, .. }
        | ScanRequestOwned::File { path }
        | ScanRequestOwned::Directory { path, .. } => Some(normalize_watch_path(path)),
    }
}

fn normalize_watch_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
