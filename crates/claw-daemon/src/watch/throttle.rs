// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::ScanTrigger;
use claw_scanner::domain::UtcTimestamp;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Default)]
pub struct WatchThrottle {
    cooldown_ms: i64,
    last_submitted_at: BTreeMap<String, UtcTimestamp>,
}

impl WatchThrottle {
    pub fn new(cooldown_ms: u64) -> Self {
        Self {
            cooldown_ms: cooldown_ms.min(i64::MAX as u64) as i64,
            last_submitted_at: BTreeMap::new(),
        }
    }

    pub fn should_submit(&mut self, trigger: &ScanTrigger, observed_at: &UtcTimestamp) -> bool {
        let key = normalize_watch_path(&trigger.path);

        if self.cooldown_ms > 0
            && self
                .last_submitted_at
                .get(&key)
                .is_some_and(|last_submitted_at| {
                    cooldown_active(last_submitted_at, observed_at, self.cooldown_ms)
                })
        {
            return false;
        }

        self.last_submitted_at.insert(key, observed_at.clone());
        true
    }
}

fn normalize_watch_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn cooldown_active(
    last_submitted_at: &UtcTimestamp,
    observed_at: &UtcTimestamp,
    cooldown_ms: i64,
) -> bool {
    let Ok(last_submitted_at) = last_submitted_at.parse() else {
        return false;
    };
    let Ok(observed_at) = observed_at.parse() else {
        return false;
    };

    observed_at
        .signed_duration_since(last_submitted_at)
        .num_milliseconds()
        < cooldown_ms
}
