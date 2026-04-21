// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{FileWatchEvent, NotifyWatchBackend, WatchCoordinator, WatchThrottle};
use crate::runtime::submission::ScanJobSubmission;
use claw_app::api::AppConfig;
use claw_scanner::Result;
use std::time::Duration;
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{self, MissedTickBehavior},
};

pub struct WatchServiceHandle {
    _backend: NotifyWatchBackend,
    task: JoinHandle<()>,
}

impl Drop for WatchServiceHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn start_watch_service(
    config: AppConfig,
    submission_tx: mpsc::UnboundedSender<ScanJobSubmission>,
) -> Result<Option<WatchServiceHandle>> {
    if !config.watch.enabled || config.watch.paths.is_empty() {
        return Ok(None);
    }

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let backend = NotifyWatchBackend::start(&config, event_tx)?;
    let task = tokio::spawn(run_watch_pipeline(config, event_rx, submission_tx));

    Ok(Some(WatchServiceHandle {
        _backend: backend,
        task,
    }))
}

pub(crate) async fn run_watch_pipeline(
    config: AppConfig,
    mut event_rx: mpsc::UnboundedReceiver<FileWatchEvent>,
    submission_tx: mpsc::UnboundedSender<ScanJobSubmission>,
) {
    let mut coordinator = WatchCoordinator::new(config.watch.debounce_ms);
    let mut throttle = WatchThrottle::new(config.watch.rescan_cooldown_ms);
    let mut tick = time::interval(flush_interval(config.watch.debounce_ms));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {

            Some(event) = event_rx.recv() => {
                coordinator.observe(event);
            }
            _ = tick.tick() => {
                let now = claw_scanner::domain::UtcTimestamp::now();
                let ready = coordinator.drain_ready(&now);
                for trigger in ready {
                    if !throttle.should_submit(&trigger, &now) {
                        continue;
                    }

                    if submission_tx.send(trigger.into_submission(config.clone(), None)).is_err() {
                        return;
                    }
                }
            }
            else => {
                return;
            }
        }
    }
}

fn flush_interval(debounce_ms: u64) -> Duration {
    let interval_ms = debounce_ms.clamp(25, 250);
    Duration::from_millis(interval_ms)
}
