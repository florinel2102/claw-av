// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::watch::{FileWatchEvent, FileWatchEventKind, run_watch_pipeline};
use claw_scanner::{api::AppConfig, runtime::JobSource};
use std::{path::PathBuf, time::Duration};
use tokio::{sync::mpsc, time::timeout};

#[tokio::test(flavor = "current_thread")]
async fn watch_pipeline_turns_ready_events_into_watcher_submissions() {
    let mut config = AppConfig::default();
    config.watch.enabled = true;
    config.watch.debounce_ms = 25;

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (submission_tx, mut submission_rx) = mpsc::unbounded_channel();

    let task = tokio::spawn(run_watch_pipeline(config.clone(), event_rx, submission_tx));

    event_tx
        .send(FileWatchEvent {
            path: PathBuf::from("/tmp/watched.bin"),
            kind: FileWatchEventKind::Modified,
            observed_at: timestamp("2026-03-25T10:00:00.000Z"),
        })
        .expect("send watch event");

    let submission = timeout(Duration::from_millis(300), submission_rx.recv())
        .await
        .expect("submission should arrive in time")
        .expect("submission should exist");

    assert_eq!(submission.source, JobSource::Watcher);
    assert_eq!(submission.config, config);
    assert_eq!(submission.ioc_path, None);

    match submission.request {
        claw_scanner::runtime::ScanRequestOwned::Target { path, recursive } => {
            assert_eq!(path, PathBuf::from("/tmp/watched.bin"));
            assert!(!recursive);
        }
        other => panic!("expected target submission, got {other:?}"),
    }

    task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn watch_pipeline_respects_rescan_cooldown() {
    let mut config = AppConfig::default();
    config.watch.enabled = true;
    config.watch.debounce_ms = 25;
    config.watch.rescan_cooldown_ms = 60_000;

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (submission_tx, mut submission_rx) = mpsc::unbounded_channel();

    let task = tokio::spawn(run_watch_pipeline(config, event_rx, submission_tx));

    event_tx
        .send(FileWatchEvent {
            path: PathBuf::from("/tmp/watched.bin"),
            kind: FileWatchEventKind::Modified,
            observed_at: timestamp("2026-03-25T10:00:00.000Z"),
        })
        .expect("send first watch event");

    let first_submission = timeout(Duration::from_millis(300), submission_rx.recv())
        .await
        .expect("first submission should arrive in time");
    assert!(first_submission.is_some(), "first submission should exist");

    event_tx
        .send(FileWatchEvent {
            path: PathBuf::from("/tmp/watched.bin"),
            kind: FileWatchEventKind::Modified,
            observed_at: timestamp("2026-03-25T10:00:00.500Z"),
        })
        .expect("send second watch event");

    let second_submission = timeout(Duration::from_millis(300), submission_rx.recv()).await;
    assert!(
        second_submission.is_err(),
        "second submission should be suppressed by cooldown"
    );

    task.abort();
}

fn timestamp(value: &str) -> claw_scanner::domain::UtcTimestamp {
    claw_scanner::domain::UtcTimestamp::from_rfc3339(value).expect("valid timestamp")
}
