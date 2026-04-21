// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod notify_backend;
mod service;
mod throttle;

use crate::runtime::submission::ScanJobSubmission;
use claw_app::api::{AppConfig, JobSource, ScanRequestOwned};
use claw_scanner::domain::UtcTimestamp;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileWatchEventKind {
    Created,
    Modified,
    Renamed,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileWatchEvent {
    pub path: PathBuf,
    pub kind: FileWatchEventKind,
    pub observed_at: UtcTimestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchTriggerReason {
    Created,
    Modified,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTrigger {
    pub path: PathBuf,
    pub reason: WatchTriggerReason,
    pub first_seen_at: UtcTimestamp,
    pub last_seen_at: UtcTimestamp,
}

impl ScanTrigger {
    pub fn into_submission(
        self,
        config: AppConfig,
        ioc_path: Option<PathBuf>,
    ) -> ScanJobSubmission {
        ScanJobSubmission {
            request: ScanRequestOwned::Target {
                path: self.path,
                recursive: false,
            },
            source: JobSource::Watcher,
            config,
            ioc_path,
        }
    }
}

#[derive(Debug)]
pub struct WatchCoordinator {
    debounce_ms: i64,
    pending: BTreeMap<String, PendingTrigger>,
}

impl WatchCoordinator {
    pub fn new(debounce_ms: u64) -> Self {
        Self {
            debounce_ms: debounce_ms.min(i64::MAX as u64) as i64,
            pending: BTreeMap::new(),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn observe(&mut self, event: FileWatchEvent) {
        let key = normalize_watch_path(&event.path);

        match event.kind {
            FileWatchEventKind::Removed => {
                self.pending.remove(&key);
            }
            FileWatchEventKind::Created
            | FileWatchEventKind::Modified
            | FileWatchEventKind::Renamed => {
                let reason = trigger_reason(event.kind);
                self.pending
                    .entry(key)
                    .and_modify(|pending| {
                        pending.reason = merge_reason(pending.reason, reason);
                        pending.path = event.path.clone();
                        pending.last_seen_at = event.observed_at.clone();
                    })
                    .or_insert_with(|| PendingTrigger {
                        path: event.path,
                        reason,
                        first_seen_at: event.observed_at.clone(),
                        last_seen_at: event.observed_at,
                    });
            }
        }
    }

    pub fn drain_ready(&mut self, observed_at: &UtcTimestamp) -> Vec<ScanTrigger> {
        let ready_keys: Vec<String> = self
            .pending
            .iter()
            .filter_map(|(key, pending)| {
                if debounce_elapsed(&pending.last_seen_at, observed_at, self.debounce_ms) {
                    Some(key.clone())
                } else {
                    None
                }
            })
            .collect();

        let mut ready = Vec::with_capacity(ready_keys.len());
        for key in ready_keys {
            let Some(pending) = self.pending.remove(&key) else {
                continue;
            };

            ready.push(ScanTrigger {
                path: pending.path,
                reason: pending.reason,
                first_seen_at: pending.first_seen_at,
                last_seen_at: pending.last_seen_at,
            });
        }

        ready
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingTrigger {
    path: PathBuf,
    reason: WatchTriggerReason,
    first_seen_at: UtcTimestamp,
    last_seen_at: UtcTimestamp,
}

fn trigger_reason(kind: FileWatchEventKind) -> WatchTriggerReason {
    match kind {
        FileWatchEventKind::Created => WatchTriggerReason::Created,
        FileWatchEventKind::Modified => WatchTriggerReason::Modified,
        FileWatchEventKind::Renamed => WatchTriggerReason::Renamed,
        FileWatchEventKind::Removed => unreachable!("removed events do not produce scan triggers"),
    }
}

fn merge_reason(existing: WatchTriggerReason, incoming: WatchTriggerReason) -> WatchTriggerReason {
    use WatchTriggerReason::{Created, Modified, Renamed};

    match (existing, incoming) {
        (Created, _) | (_, Created) => Created,
        (Renamed, _) | (_, Renamed) => Renamed,
        _ => Modified,
    }
}

fn normalize_watch_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn debounce_elapsed(
    last_seen_at: &UtcTimestamp,
    observed_at: &UtcTimestamp,
    debounce_ms: i64,
) -> bool {
    let Ok(last_seen_at) = last_seen_at.parse() else {
        return false;
    };
    let Ok(observed_at) = observed_at.parse() else {
        return false;
    };

    observed_at
        .signed_duration_since(last_seen_at)
        .num_milliseconds()
        >= debounce_ms
}

pub use notify_backend::{NotifyWatchBackend, NotifyWatchBackendKind};
#[cfg(test)]
pub(crate) use service::run_watch_pipeline;
pub use service::{WatchServiceHandle, start_watch_service};
pub use throttle::WatchThrottle;
