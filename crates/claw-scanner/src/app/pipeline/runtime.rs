// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::ScanResources;
use crate::{
    Result,
    app::config::AppConfig,
    infra::{
        ioc_loader::IocDatabase,
        yara::{self, YaraEngine},
    },
};
#[cfg(feature = "sandbox")]
use std::sync::atomic::AtomicUsize;

pub(crate) struct ScannerRuntime<'a> {
    config: &'a AppConfig,
    ioc_database: Option<&'a IocDatabase>,
    yara_engine: Option<YaraEngine>,
    #[cfg(feature = "sandbox")]
    sandbox_engine: Option<SandboxEngineHandle>,
    #[cfg(feature = "sandbox")]
    sandbox_escalation_count: AtomicUsize,
}

#[cfg(feature = "sandbox")]
#[allow(dead_code)]
enum SandboxEngineHandle {
    Noop(claw_sandbox::NoopSandboxEngine),
    #[cfg(feature = "unicorn")]
    Unicorn(claw_sandbox::UnicornSandboxEngine),
}

#[cfg(feature = "sandbox")]
impl claw_sandbox::SandboxEngine for SandboxEngineHandle {
    fn analyze(
        &self,
        target: &claw_sandbox::SandboxTarget,
        budget: &claw_sandbox::SandboxBudget,
    ) -> claw_sandbox::SandboxResult {
        match self {
            Self::Noop(engine) => engine.analyze(target, budget),
            #[cfg(feature = "unicorn")]
            Self::Unicorn(engine) => engine.analyze(target, budget),
        }
    }
}

impl<'a> ScannerRuntime<'a> {
    pub(crate) fn load(
        config: &'a AppConfig,
        ioc_database: Option<&'a IocDatabase>,
    ) -> Result<Self> {
        Ok(Self {
            config,
            ioc_database,
            yara_engine: yara::load_engine(config)?,
            #[cfg(feature = "sandbox")]
            sandbox_engine: None,
            #[cfg(feature = "sandbox")]
            sandbox_escalation_count: AtomicUsize::new(0),
        })
    }

    pub(crate) fn resources(&'a self) -> ScanResources<'a> {
        ScanResources {
            config: self.config,
            ioc_database: self.ioc_database,
            yara_engine: self.yara_engine.as_ref(),
            #[cfg(feature = "sandbox")]
            sandbox_engine: self
                .sandbox_engine
                .as_ref()
                .map(|engine| engine as &dyn claw_sandbox::SandboxEngine),
            #[cfg(feature = "sandbox")]
            sandbox_escalation_count: Some(&self.sandbox_escalation_count),
        }
    }
}

#[cfg(all(test, feature = "unicorn"))]
mod tests {
    use claw_sandbox::{
        SandboxBudget, SandboxEngine, SandboxStopReason, SandboxTarget, UnicornSandboxEngine,
    };
    use std::path::PathBuf;

    #[test]
    fn unicorn_adapter_skeleton_compiles_and_returns_controlled_trace() {
        let engine = UnicornSandboxEngine;
        let target = SandboxTarget {
            path: PathBuf::from("/tmp/sample.bin"),
            sha256: String::from("abc123"),
        };

        let result = engine.analyze(&target, &SandboxBudget::default());

        assert_eq!(result.score_delta, 0);
        assert_eq!(result.trace.stop_reason, SandboxStopReason::EngineError);
    }
}
