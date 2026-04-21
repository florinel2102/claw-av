// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::watch::{
    FileWatchEvent, FileWatchEventKind, ScanTrigger, WatchCoordinator, WatchTriggerReason,
};
use claw_app::api::AppConfig;
use std::path::PathBuf;

#[test]
fn coalesces_multiple_modifications_into_one_trigger_after_debounce() {
    let mut coordinator = WatchCoordinator::new(300);
    let path = PathBuf::from("/tmp/sample.exe");

    coordinator.observe(event(
        path.clone(),
        FileWatchEventKind::Modified,
        "2026-03-25T10:00:00.000Z",
    ));
    coordinator.observe(event(
        path.clone(),
        FileWatchEventKind::Modified,
        "2026-03-25T10:00:00.100Z",
    ));

    assert!(
        coordinator
            .drain_ready(&timestamp("2026-03-25T10:00:00.250Z"))
            .is_empty()
    );

    let ready = coordinator.drain_ready(&timestamp("2026-03-25T10:00:00.401Z"));
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].path, path);
    assert_eq!(ready[0].reason, WatchTriggerReason::Modified);
    assert_eq!(ready[0].first_seen_at.as_str(), "2026-03-25T10:00:00.000Z");
    assert_eq!(ready[0].last_seen_at.as_str(), "2026-03-25T10:00:00.100Z");
    assert_eq!(coordinator.pending_len(), 0);
}

#[test]
fn removed_events_clear_pending_work() {
    let mut coordinator = WatchCoordinator::new(300);
    let path = PathBuf::from("/tmp/payload.bin");

    coordinator.observe(event(
        path.clone(),
        FileWatchEventKind::Created,
        "2026-03-25T10:00:00.000Z",
    ));
    coordinator.observe(event(
        path,
        FileWatchEventKind::Removed,
        "2026-03-25T10:00:00.050Z",
    ));

    assert!(
        coordinator
            .drain_ready(&timestamp("2026-03-25T10:00:01.000Z"))
            .is_empty()
    );
    assert_eq!(coordinator.pending_len(), 0);
}

#[test]
fn renamed_reason_wins_over_followup_modification() {
    let mut coordinator = WatchCoordinator::new(300);
    let path = PathBuf::from("/tmp/renamed.bin");

    coordinator.observe(event(
        path.clone(),
        FileWatchEventKind::Renamed,
        "2026-03-25T10:00:00.000Z",
    ));
    coordinator.observe(event(
        path.clone(),
        FileWatchEventKind::Modified,
        "2026-03-25T10:00:00.150Z",
    ));

    let ready = coordinator.drain_ready(&timestamp("2026-03-25T10:00:00.500Z"));
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].path, path);
    assert_eq!(ready[0].reason, WatchTriggerReason::Renamed);
}

#[test]
fn scan_trigger_converts_into_watcher_submission() {
    let trigger = ScanTrigger {
        path: PathBuf::from("/tmp/dropper.exe"),
        reason: WatchTriggerReason::Created,
        first_seen_at: timestamp("2026-03-25T10:00:00.000Z"),
        last_seen_at: timestamp("2026-03-25T10:00:00.100Z"),
    };
    let config = AppConfig::default();
    let submission = trigger.into_submission(config.clone(), Some(PathBuf::from("/tmp/iocs.txt")));

    assert!(matches!(
        submission.request,
        claw_scanner::runtime::ScanRequestOwned::Target { .. }
    ));
    assert_eq!(submission.source, claw_scanner::runtime::JobSource::Watcher);
    assert_eq!(submission.config, config);
    assert_eq!(submission.ioc_path, Some(PathBuf::from("/tmp/iocs.txt")));
}

fn event(path: PathBuf, kind: FileWatchEventKind, observed_at: &str) -> FileWatchEvent {
    FileWatchEvent {
        path,
        kind,
        observed_at: timestamp(observed_at),
    }
}

fn timestamp(value: &str) -> claw_scanner::domain::UtcTimestamp {
    claw_scanner::domain::UtcTimestamp::from_rfc3339(value).expect("valid timestamp")
}
