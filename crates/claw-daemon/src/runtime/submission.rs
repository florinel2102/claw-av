// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api::{AppConfig, JobSource, ScanRequestOwned};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ScanJobSubmission {
    pub request: ScanRequestOwned,
    pub source: JobSource,
    pub config: AppConfig,
    pub ioc_path: Option<PathBuf>,
}
