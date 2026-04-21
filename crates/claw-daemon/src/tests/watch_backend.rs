// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::watch::{FileWatchEvent, NotifyWatchBackend, NotifyWatchBackendKind};
use claw_app::api::AppConfig;
use tempfile::tempdir;
use tokio::sync::mpsc;

#[test]
fn prefer_polling_selects_poll_backend() {
    let watched_dir = tempdir().expect("tempdir");
    let mut config = AppConfig::default();
    config.watch.enabled = true;
    config.watch.paths.push(watched_dir.path().to_path_buf());
    config.watch.prefer_polling = true;
    config.watch.poll_interval_ms = 50;

    let (tx, _rx) = mpsc::unbounded_channel::<FileWatchEvent>();
    let backend = NotifyWatchBackend::start(&config, tx).expect("start watch backend");

    assert_eq!(backend.kind(), NotifyWatchBackendKind::Polling);
}
