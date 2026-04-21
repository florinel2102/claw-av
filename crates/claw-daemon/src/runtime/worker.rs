// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    queue::{
        EnqueueError, EnqueueOutcome, InMemoryJobQueue, JobExecutionRecord, JobLifecycleEvent,
    },
    submission::ScanJobSubmission,
};
use claw_app::api::{
    AppConfig, DirectoryScanProgress, IocDatabase, JobId, JobResult, JobStatus, JobSummary,
};
use claw_ipc::IpcStreamEvent;
use claw_scanner::Result;
use std::collections::VecDeque;
use tokio::sync::broadcast;

#[derive(Debug)]
pub struct ScanWorker {
    queue: InMemoryJobQueue,
    finished: VecDeque<JobExecutionRecord>,
}

impl ScanWorker {
    pub fn new(config: AppConfig, _ioc_database: Option<IocDatabase>) -> Self {
        let queue = InMemoryJobQueue::with_limits(
            config.daemon.max_queue_depth,
            config.daemon.recent_jobs_limit,
        );

        Self {
            queue,
            finished: VecDeque::new(),
        }
    }

    pub fn set_event_sink(&mut self, event_tx: broadcast::Sender<claw_ipc::IpcStreamEnvelope>) {
        self.queue.set_event_sink(event_tx);
    }

    pub fn submit(
        &mut self,
        submission: ScanJobSubmission,
    ) -> std::result::Result<EnqueueOutcome, EnqueueError> {
        self.queue.enqueue(submission)
    }

    pub fn pending_len(&self) -> usize {
        self.queue.pending_len()
    }

    pub fn max_queue_depth(&self) -> usize {
        self.queue.max_queue_depth()
    }

    pub fn recent_jobs_limit(&self) -> usize {
        self.queue.recent_jobs_limit()
    }

    pub fn apply_runtime_config(&mut self, config: &AppConfig) {
        self.queue.apply_runtime_limits(
            config.daemon.max_queue_depth,
            config.daemon.recent_jobs_limit,
        );
    }

    pub fn remaining_capacity(&self) -> usize {
        self.queue.remaining_capacity()
    }

    pub fn status(&self, job_id: JobId) -> Option<JobStatus> {
        self.queue.status(job_id)
    }

    pub fn result(&self, job_id: JobId) -> Option<&JobResult> {
        self.queue.result(job_id)
    }

    pub fn failure(&self, job_id: JobId) -> Option<&str> {
        self.queue.failure(job_id)
    }

    pub fn pending_jobs(&self) -> Vec<JobSummary> {
        self.queue.pending_jobs()
    }

    pub fn recent_jobs(&self) -> Vec<JobSummary> {
        self.queue.recent_jobs()
    }

    pub fn recent_events(&self, limit: usize) -> Vec<JobLifecycleEvent> {
        self.queue.recent_events(limit)
    }

    pub fn event_count(&self) -> usize {
        self.queue.event_count()
    }

    pub fn events_since(&self, offset: usize) -> Vec<JobLifecycleEvent> {
        self.queue.events_since(offset)
    }

    pub fn cancel(&mut self, job_id: JobId) -> Option<JobExecutionRecord> {
        let record = self.queue.cancel(job_id)?;
        self.finished.push_back(record.clone());
        Some(record)
    }

    pub fn tick(&mut self) -> Result<Option<JobExecutionRecord>> {
        let mut progress = |_progress: DirectoryScanProgress| {};
        self.tick_with_progress(&mut progress)
    }

    pub fn tick_with_progress<F>(&mut self, progress: &mut F) -> Result<Option<JobExecutionRecord>>
    where
        F: FnMut(DirectoryScanProgress),
    {
        let Some(record) = self.queue.run_next_with_progress(progress)? else {
            return Ok(None);
        };

        self.finished.push_back(record.clone());
        Ok(Some(record))
    }

    pub fn run_until_idle(&mut self) -> Result<Vec<JobExecutionRecord>> {
        let mut records = Vec::new();
        while let Some(record) = self.tick()? {
            records.push(record);
        }
        Ok(records)
    }

    pub fn run_until_idle_with_progress<F>(
        &mut self,
        progress: &mut F,
    ) -> Result<Vec<JobExecutionRecord>>
    where
        F: FnMut(DirectoryScanProgress),
    {
        let mut records = Vec::new();
        while let Some(record) = self.tick_with_progress(progress)? {
            records.push(record);
        }
        Ok(records)
    }

    pub fn drain_finished(&mut self) -> Vec<JobExecutionRecord> {
        self.finished.drain(..).collect()
    }

    pub fn emit_stream_event(&mut self, event: IpcStreamEvent) {
        self.queue.emit_stream_event(event);
    }
}
