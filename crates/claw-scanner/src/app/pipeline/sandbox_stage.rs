// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{PreparedArtifact, ScanResources};
use crate::Result;
use crate::domain::{Finding, SandboxTrace, Verdict};
#[cfg(feature = "sandbox")]
use crate::domain::{SandboxEventKind, SandboxStopReason, SandboxTraceEvent};

#[cfg(feature = "sandbox")]
pub(crate) fn run(
    artifact: &PreparedArtifact,
    findings: &[Finding],
    verdict: Verdict,
    resources: ScanResources<'_>,
) -> Result<Option<SandboxTrace>> {
    let Some(engine) = resources.sandbox_engine else {
        return Ok(None);
    };
    if !should_escalate(findings, verdict, resources) {
        return Ok(None);
    }
    if !reserve_escalation_slot(resources) {
        return Ok(None);
    }

    let target = claw_sandbox::SandboxTarget {
        path: artifact.file.path.clone(),
        sha256: artifact.sha256.clone(),
    };
    let budget = claw_sandbox::SandboxBudget {
        max_duration: std::time::Duration::from_millis(
            resources.config.sandbox.budget.max_duration_ms,
        ),
        max_steps: resources.config.sandbox.budget.max_steps,
        max_memory_bytes: resources.config.sandbox.budget.max_memory_bytes,
    };
    let trace = engine.analyze(&target, &budget).trace;

    Ok(Some(SandboxTrace {
        events: trace
            .events
            .into_iter()
            .map(|event| SandboxTraceEvent {
                timestamp_ms: event.timestamp_ms,
                kind: match event.kind {
                    claw_sandbox::SandboxEventKind::ApiCall => SandboxEventKind::ApiCall,
                    claw_sandbox::SandboxEventKind::Syscall => SandboxEventKind::Syscall,
                },
                target: event.target,
                arguments: event.arguments,
            })
            .collect(),
        event_limit: trace.event_limit,
        dropped_event_count: trace.dropped_event_count,
        stop_reason: match trace.stop_reason {
            claw_sandbox::SandboxStopReason::Completed => SandboxStopReason::Completed,
            claw_sandbox::SandboxStopReason::BudgetTimeout => SandboxStopReason::BudgetTimeout,
            claw_sandbox::SandboxStopReason::BudgetStepLimit => SandboxStopReason::BudgetStepLimit,
            claw_sandbox::SandboxStopReason::BudgetMemoryLimit => {
                SandboxStopReason::BudgetMemoryLimit
            }
            claw_sandbox::SandboxStopReason::EventLimitReached => {
                SandboxStopReason::EventLimitReached
            }
            claw_sandbox::SandboxStopReason::EngineError => SandboxStopReason::EngineError,
        },
        elapsed_ms: trace.elapsed_ms,
    }))
}

#[cfg(not(feature = "sandbox"))]
pub(crate) fn run(
    _artifact: &PreparedArtifact,
    _findings: &[Finding],
    _verdict: Verdict,
    _resources: ScanResources<'_>,
) -> Result<Option<SandboxTrace>> {
    Ok(None)
}

#[cfg(feature = "sandbox")]
fn should_escalate(findings: &[Finding], verdict: Verdict, resources: ScanResources<'_>) -> bool {
    if !resources.config.sandbox.enabled {
        return false;
    }

    if verdict_rank(verdict) < verdict_rank(resources.config.sandbox.escalation.min_verdict) {
        return false;
    }

    let families = &resources.config.sandbox.escalation.families;
    if families.is_empty() {
        return true;
    }

    findings.iter().any(|finding| {
        finding
            .attribution
            .family
            .is_some_and(|family| families.contains(&family))
    })
}

#[cfg(feature = "sandbox")]
fn reserve_escalation_slot(resources: ScanResources<'_>) -> bool {
    let Some(counter) = resources.sandbox_escalation_count else {
        return false;
    };

    let limit = resources.config.sandbox.escalation.max_samples_per_scan;
    if limit == 0 {
        return false;
    }

    let previous = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if previous < limit {
        return true;
    }

    counter.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    false
}

#[cfg(feature = "sandbox")]
fn verdict_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Clean => 0,
        Verdict::LowRisk => 1,
        Verdict::Suspicious => 2,
        Verdict::Malicious => 3,
    }
}

#[cfg(all(test, feature = "sandbox"))]
mod tests {
    use super::{reserve_escalation_slot, should_escalate};
    use crate::{
        app::config::AppConfig,
        app::pipeline::ScanResources,
        domain::{DetectionFamily, Finding, FindingAttribution, Severity, Verdict},
    };
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn does_not_escalate_when_verdict_is_below_minimum() {
        let mut config = AppConfig::default();
        config.sandbox.enabled = true;
        config.sandbox.escalation.min_verdict = Verdict::Suspicious;

        let counter = AtomicUsize::new(0);
        let resources = ScanResources {
            config: &config,
            ioc_database: None,
            yara_engine: None,
            sandbox_engine: None,
            sandbox_escalation_count: Some(&counter),
        };

        assert!(!should_escalate(&[], Verdict::LowRisk, resources));
    }

    #[test]
    fn escalates_only_for_allowed_families_when_filter_is_configured() {
        let mut config = AppConfig::default();
        config.sandbox.enabled = true;
        config.sandbox.escalation.min_verdict = Verdict::Suspicious;
        config.sandbox.escalation.families = vec![DetectionFamily::Script];

        let script_finding = Finding::new(
            "script.downloader",
            "Script downloader",
            Severity::High,
            "tests.script",
            "synthetic",
            50,
        )
        .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script)));
        let pe_finding = Finding::new(
            "pe.inject",
            "PE injection",
            Severity::High,
            "tests.pe",
            "synthetic",
            50,
        )
        .with_attribution(FindingAttribution::heuristic(Some(
            DetectionFamily::PortableExecutable,
        )));

        let counter = AtomicUsize::new(0);
        let resources = ScanResources {
            config: &config,
            ioc_database: None,
            yara_engine: None,
            sandbox_engine: None,
            sandbox_escalation_count: Some(&counter),
        };

        assert!(should_escalate(
            std::slice::from_ref(&script_finding),
            Verdict::Suspicious,
            resources,
        ));
        assert!(!should_escalate(
            std::slice::from_ref(&pe_finding),
            Verdict::Suspicious,
            resources,
        ));
    }

    #[test]
    fn enforces_max_samples_per_scan_limit() {
        let mut config = AppConfig::default();
        config.sandbox.enabled = true;
        config.sandbox.escalation.max_samples_per_scan = 1;

        let counter = AtomicUsize::new(0);
        let resources = ScanResources {
            config: &config,
            ioc_database: None,
            yara_engine: None,
            sandbox_engine: None,
            sandbox_escalation_count: Some(&counter),
        };

        assert!(reserve_escalation_slot(resources));
        assert!(!reserve_escalation_slot(resources));
    }
}
