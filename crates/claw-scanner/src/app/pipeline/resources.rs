// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::config::AppConfig,
    infra::{ioc_loader::IocDatabase, yara::YaraEngine},
};
#[cfg(feature = "sandbox")]
use std::sync::atomic::AtomicUsize;

#[derive(Clone, Copy)]
pub(crate) struct ScanResources<'a> {
    pub config: &'a AppConfig,
    pub ioc_database: Option<&'a IocDatabase>,
    pub yara_engine: Option<&'a YaraEngine>,
    #[cfg(feature = "sandbox")]
    pub sandbox_engine: Option<&'a dyn claw_sandbox::SandboxEngine>,
    #[cfg(feature = "sandbox")]
    pub sandbox_escalation_count: Option<&'a AtomicUsize>,
}
