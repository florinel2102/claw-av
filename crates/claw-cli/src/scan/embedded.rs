// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::{api, domain::ScanTargetReport};
use std::path::Path;

pub(crate) fn scan_target(
    path: &Path,
    recursive: bool,
    config: &api::AppConfig,
    ioc_database: Option<&api::IocDatabase>,
) -> claw_app::Result<ScanTargetReport> {
    api::scan_target(path, recursive, ioc_database, config)
}
