// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{RecentEventEntry, RecentJobEntry, ScanWorkerService, mappings};
use claw_ipc::{IpcBootstrapState, IpcQuarantineCounts};
use claw_scanner::{ClawError, Result, runtime::JobStatus};
use claw_store::api::{self as store_api, NewStoredDaemonEvent, NewStoredDaemonJob};

impl ScanWorkerService {
    pub(super) fn normalize_in_flight_jobs_from_previous_sessions(&self) {
        let _ = store_api::mark_stale_daemon_jobs_as_failed(
            &self.daemon_session_id,
            "daemon restarted before completion",
            &self.config,
        );
    }

    pub(super) fn persist_new_events(&mut self) -> Result<()> {
        let current_count = self.worker.event_count();
        if self.persisted_event_count > current_count {
            self.persisted_event_count = current_count;
        }

        let new_events = self.worker.events_since(self.persisted_event_count);
        if new_events.is_empty() {
            self.persisted_event_count = current_count;
            return Ok(());
        }

        for event in new_events {
            let request_json = event
                .request
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(ClawError::Json)?;
            self.persist_job_snapshot(&event, request_json.as_deref())?;

            let stored = NewStoredDaemonEvent {
                kind: mappings::store_kind(event.kind),
                observed_at: event.observed_at,
                job_id: event.job_id.map(|job_id| job_id.0),
                source: event.source.map(mappings::store_source),
                request_json,
                detail: event.detail,
            };
            store_api::append_daemon_event(&stored, &self.config)?;
            self.persisted_event_count = self.persisted_event_count.saturating_add(1);
        }

        self.persisted_event_count = self.worker.event_count();
        Ok(())
    }

    pub(super) fn load_recent_events(
        &self,
        limit: usize,
        before_id: Option<u64>,
    ) -> Vec<RecentEventEntry> {
        match store_api::list_recent_daemon_events_window(limit, before_id, &self.config) {
            Ok(events) => events
                .into_iter()
                .map(mappings::from_stored_event)
                .collect(),
            Err(_) => {
                if before_id.is_some() {
                    return Vec::new();
                }
                self.worker
                    .recent_events(limit)
                    .into_iter()
                    .map(|event| RecentEventEntry {
                        cursor_id: None,
                        event,
                    })
                    .collect()
            }
        }
    }

    pub(super) fn load_recent_jobs(
        &self,
        limit: Option<usize>,
        before_id: Option<u64>,
    ) -> Vec<RecentJobEntry> {
        let effective_limit = limit.unwrap_or_else(|| self.worker.recent_jobs_limit());
        match store_api::list_recent_daemon_jobs_window(effective_limit, before_id, &self.config) {
            Ok(jobs) => jobs
                .into_iter()
                .filter_map(mappings::from_stored_job)
                .collect::<Vec<_>>(),
            Err(_) => {
                if before_id.is_some() {
                    return Vec::new();
                }
                self.worker
                    .recent_jobs()
                    .into_iter()
                    .take(effective_limit)
                    .map(|summary| RecentJobEntry {
                        cursor_id: None,
                        summary,
                    })
                    .collect()
            }
        }
    }

    pub(super) fn load_bootstrap_state(&mut self) -> Result<IpcBootstrapState> {
        self.persist_new_events()?;

        let recent_jobs = self
            .load_recent_jobs(Some(self.worker.recent_jobs_limit()), None)
            .into_iter()
            .map(Into::into)
            .collect();
        let quarantine_counts = claw_app::api::load_quarantine_counts(&self.config)?;

        Ok(IpcBootstrapState {
            captured_at: claw_scanner::domain::UtcTimestamp::now(),
            capabilities: claw_ipc::bootstrap_capabilities(),
            runtime_health: self.runtime_health(),
            dashboard_summary: claw_app::api::load_dashboard_summary_with_window(7, &self.config)?,
            history_index: claw_app::api::load_history_index(&self.config)?,
            recent_jobs,
            quarantine_counts: IpcQuarantineCounts {
                active: quarantine_counts.active,
                restored: quarantine_counts.restored,
                deleted: quarantine_counts.deleted,
                total: quarantine_counts.total,
            },
        })
    }

    fn persist_job_snapshot(
        &mut self,
        event: &crate::runtime::queue::JobLifecycleEvent,
        request_json: Option<&str>,
    ) -> Result<()> {
        let Some(job_id) = event.job_id else {
            return Ok(());
        };
        let Some(status) = mappings::job_status_for_event(event.kind) else {
            return Ok(());
        };

        if status == JobStatus::Queued {
            self.job_submitted_at
                .insert(job_id, event.observed_at.clone());
        }

        let submitted_at = self
            .job_submitted_at
            .get(&job_id)
            .cloned()
            .unwrap_or_else(|| event.observed_at.clone());

        let stored_job = NewStoredDaemonJob {
            session_id: self.daemon_session_id.clone(),
            job_id: job_id.0,
            status: mappings::store_job_status(status),
            source: event.source.map(mappings::store_job_source),
            request_json: request_json.map(str::to_owned),
            submitted_at,
            updated_at: event.observed_at.clone(),
            detail: event.detail.clone(),
        };
        store_api::upsert_daemon_job(&stored_job, &self.config)?;

        if matches!(
            status,
            JobStatus::Finished | JobStatus::Failed | JobStatus::Cancelled
        ) {
            self.job_submitted_at.remove(&job_id);
        }

        Ok(())
    }
}
