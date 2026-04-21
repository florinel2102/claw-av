// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{FileWatchEvent, FileWatchEventKind};
use claw_app::api::AppConfig;
use claw_scanner::{ClawError, Result, domain::UtcTimestamp};
use notify::{
    Config, Event, EventKind, PollWatcher, RecommendedWatcher, RecursiveMode, Watcher,
    event::ModifyKind, recommended_watcher,
};
use std::{io, path::Path, path::PathBuf, time::Duration};
use tokio::sync::mpsc;

pub struct NotifyWatchBackend {
    kind: NotifyWatchBackendKind,
    _watcher: WatcherHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyWatchBackendKind {
    Native,
    Polling,
}

#[allow(dead_code)]
enum WatcherHandle {
    Native(RecommendedWatcher),
    Polling(PollWatcher),
}

impl NotifyWatchBackend {
    pub fn start(config: &AppConfig, tx: mpsc::UnboundedSender<FileWatchEvent>) -> Result<Self> {
        if config.watch.prefer_polling {
            return start_poll_watcher(config, tx);
        }

        match start_native_watcher(config, tx.clone()) {
            Ok(backend) => Ok(backend),
            Err(_) => start_poll_watcher(config, tx),
        }
    }

    pub fn kind(&self) -> NotifyWatchBackendKind {
        self.kind
    }
}

fn start_native_watcher(
    config: &AppConfig,
    tx: mpsc::UnboundedSender<FileWatchEvent>,
) -> Result<NotifyWatchBackend> {
    let mut watcher =
        recommended_watcher(event_handler(tx)).map_err(|error| io_error(Path::new("."), error))?;

    for path in &config.watch.paths {
        watcher
            .watch(path, recursive_mode(config))
            .map_err(|error| io_error(path, error))?;
    }

    Ok(NotifyWatchBackend {
        kind: NotifyWatchBackendKind::Native,
        _watcher: WatcherHandle::Native(watcher),
    })
}

fn start_poll_watcher(
    config: &AppConfig,
    tx: mpsc::UnboundedSender<FileWatchEvent>,
) -> Result<NotifyWatchBackend> {
    let watcher_config =
        Config::default().with_poll_interval(Duration::from_millis(config.watch.poll_interval_ms));
    let mut watcher = PollWatcher::new(event_handler(tx), watcher_config)
        .map_err(|error| io_error(Path::new("."), error))?;

    for path in &config.watch.paths {
        watcher
            .watch(path, recursive_mode(config))
            .map_err(|error| io_error(path, error))?;
    }

    Ok(NotifyWatchBackend {
        kind: NotifyWatchBackendKind::Polling,
        _watcher: WatcherHandle::Polling(watcher),
    })
}

fn recursive_mode(config: &AppConfig) -> RecursiveMode {
    if config.watch.recursive {
        RecursiveMode::Recursive
    } else {
        RecursiveMode::NonRecursive
    }
}

fn event_handler(
    tx: mpsc::UnboundedSender<FileWatchEvent>,
) -> impl FnMut(notify::Result<Event>) + Send + 'static {
    move |result: notify::Result<Event>| {
        let observed_at = UtcTimestamp::now();
        let Ok(events) = result.map(|event| map_notify_event(event, &observed_at)) else {
            return;
        };

        for event in events {
            let _ = tx.send(event);
        }
    }
}

fn map_notify_event(event: Event, observed_at: &UtcTimestamp) -> Vec<FileWatchEvent> {
    let Some(kind) = map_event_kind(&event.kind) else {
        return Vec::new();
    };

    event
        .paths
        .into_iter()
        .map(|path| FileWatchEvent {
            path,
            kind,
            observed_at: observed_at.clone(),
        })
        .collect()
}

fn map_event_kind(kind: &EventKind) -> Option<FileWatchEventKind> {
    match kind {
        EventKind::Create(_) => Some(FileWatchEventKind::Created),
        EventKind::Modify(ModifyKind::Name(_)) => Some(FileWatchEventKind::Renamed),
        EventKind::Modify(_) => Some(FileWatchEventKind::Modified),
        EventKind::Remove(_) => Some(FileWatchEventKind::Removed),
        _ => None,
    }
}

fn io_error(path: &Path, error: notify::Error) -> ClawError {
    ClawError::Io {
        path: if path == Path::new(".") {
            PathBuf::from(".")
        } else {
            path.to_path_buf()
        },
        source: io::Error::other(error.to_string()),
    }
}
