// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::watch::{ScanTrigger, WatchThrottle, WatchTriggerReason};
use std::path::PathBuf;

#[test]
fn zero_cooldown_allows_repeated_submissions() {
    let mut throttle = WatchThrottle::new(0);
    let trigger = trigger("/tmp/repeat.exe");

    assert!(throttle.should_submit(&trigger, &timestamp("2026-03-27T10:00:00.000Z")));
    assert!(throttle.should_submit(&trigger, &timestamp("2026-03-27T10:00:00.050Z")));
}

#[test]
fn cooldown_suppresses_repeated_submissions_for_same_path() {
    let mut throttle = WatchThrottle::new(1_000);
    let trigger = trigger("/tmp/repeat.exe");

    assert!(throttle.should_submit(&trigger, &timestamp("2026-03-27T10:00:00.000Z")));
    assert!(!throttle.should_submit(&trigger, &timestamp("2026-03-27T10:00:00.500Z")));
}

#[test]
fn cooldown_expires_and_allows_submission_again() {
    let mut throttle = WatchThrottle::new(1_000);
    let trigger = trigger("/tmp/repeat.exe");

    assert!(throttle.should_submit(&trigger, &timestamp("2026-03-27T10:00:00.000Z")));
    assert!(throttle.should_submit(&trigger, &timestamp("2026-03-27T10:00:01.100Z")));
}

fn trigger(path: &str) -> ScanTrigger {
    ScanTrigger {
        path: PathBuf::from(path),
        reason: WatchTriggerReason::Modified,
        first_seen_at: timestamp("2026-03-27T10:00:00.000Z"),
        last_seen_at: timestamp("2026-03-27T10:00:00.000Z"),
    }
}

fn timestamp(value: &str) -> claw_scanner::domain::UtcTimestamp {
    claw_scanner::domain::UtcTimestamp::from_rfc3339(value).expect("valid timestamp")
}
