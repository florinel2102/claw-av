// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::sync::OnceLock;
use tracing::level_filters::LevelFilter;

pub(crate) fn init(debug_enabled: bool) {
    static LOGGING: OnceLock<()> = OnceLock::new();

    LOGGING.get_or_init(|| {
        let max_level = if debug_enabled {
            LevelFilter::DEBUG
        } else {
            LevelFilter::WARN
        };
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(max_level)
            .with_target(debug_enabled)
            .with_thread_ids(debug_enabled)
            .with_thread_names(debug_enabled)
            .without_time()
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);

        tracing::debug!("debug logging enabled");
    });
}
