// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api::{self, AppConfig, YaraEngineCacheState, YaraEngineCacheStatus};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct YaraRuntimeStatus {
    pub enabled: bool,
    pub rules_path: PathBuf,
    pub state: YaraRuntimeState,
    pub compile_attempts: u64,
    pub files_tracked: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum YaraRuntimeState {
    Disabled,
    Loaded,
    Stale,
    Failed,
}

#[derive(Debug, Clone)]
pub struct YaraRuntime {
    config: AppConfig,
    status: YaraRuntimeStatus,
}

impl YaraRuntime {
    pub fn new(config: AppConfig) -> Self {
        let status = initial_status(&config);

        Self { config, status }
    }

    pub fn refresh(&mut self) {
        self.status = match api::refresh_yara_engine_cache(&self.config) {
            Ok(Some(status)) => map_cache_status(status),
            Ok(None) => initial_status(&self.config),
            Err(error) => YaraRuntimeStatus {
                enabled: self.config.yara.enabled,
                rules_path: self.config.rules.path.clone(),
                state: YaraRuntimeState::Failed,
                compile_attempts: 0,
                files_tracked: 0,
                last_error: Some(error.to_string()),
            },
        };
    }

    pub fn status(&self) -> YaraRuntimeStatus {
        self.status.clone()
    }

    pub fn apply_config(&mut self, config: AppConfig) {
        self.config = config;
        self.status = initial_status(&self.config);
    }
}

fn initial_status(config: &AppConfig) -> YaraRuntimeStatus {
    YaraRuntimeStatus {
        enabled: config.yara.enabled,
        rules_path: config.rules.path.clone(),
        state: if config.yara.enabled {
            YaraRuntimeState::Failed
        } else {
            YaraRuntimeState::Disabled
        },
        compile_attempts: 0,
        files_tracked: 0,
        last_error: if config.yara.enabled {
            Some(String::from("YARA engine not loaded yet"))
        } else {
            None
        },
    }
}

fn map_cache_status(status: YaraEngineCacheStatus) -> YaraRuntimeStatus {
    YaraRuntimeStatus {
        enabled: true,
        rules_path: status.rules_path,
        state: match status.state {
            YaraEngineCacheState::Loaded => YaraRuntimeState::Loaded,
            YaraEngineCacheState::Stale => YaraRuntimeState::Stale,
            YaraEngineCacheState::Failed => YaraRuntimeState::Failed,
        },
        compile_attempts: status.compile_attempts,
        files_tracked: status.files_tracked,
        last_error: status.last_error,
    }
}
