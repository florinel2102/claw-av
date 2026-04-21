// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub(crate) mod daemon;
pub(crate) mod daemon_client;
pub(crate) mod embedded;

use crate::cli;
use claw_app::{api, domain::ScanTargetReport};

pub(crate) fn scan_target(
    args: &cli::ScanArgs,
    config: &api::AppConfig,
    ioc_database: Option<&api::IocDatabase>,
    daemon_bin: Option<&std::path::Path>,
) -> claw_app::Result<ScanTargetReport> {
    if args.daemon {
        daemon::scan_target(
            &args.target,
            args.recursive,
            config,
            ioc_database,
            daemon_bin,
        )
    } else {
        embedded::scan_target(&args.target, args.recursive, config, ioc_database)
    }
}
