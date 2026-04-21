// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    DetectionFamily, Evidence, Finding, FindingAttribution, SandboxEventKind, SandboxStopReason,
    SandboxTrace, Severity,
};

pub(crate) fn derive_dynamic_findings(trace: &SandboxTrace, max_score_delta: u32) -> Vec<Finding> {
    if max_score_delta == 0 {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    let api_call_count = trace
        .events
        .iter()
        .filter(|event| event.kind == SandboxEventKind::ApiCall)
        .count();

    let syscall_count = trace
        .events
        .iter()
        .filter(|event| event.kind == SandboxEventKind::Syscall)
        .count();

    if api_call_count > 0 {
        candidates.push((
            "sandbox.api_activity",
            "Sandbox API Activity",
            Severity::Low,
            format!(
                "Dynamic analysis observed {api_call_count} API call event(s) in the sandbox trace."
            ),
            8_u32,
            vec![
                Evidence::heuristic("Sandbox observed API call activity")
                    .with_detail("api_calls", api_call_count.to_string()),
            ],
        ));
    }

    if syscall_count > 0 {
        candidates.push((
            "sandbox.syscall_activity",
            "Sandbox Syscall Activity",
            Severity::Low,
            format!(
                "Dynamic analysis observed {syscall_count} syscall event(s) in the sandbox trace."
            ),
            8_u32,
            vec![
                Evidence::heuristic("Sandbox observed syscall activity")
                    .with_detail("syscalls", syscall_count.to_string()),
            ],
        ));
    }

    if trace.dropped_event_count > 0 {
        candidates.push((
            "sandbox.trace_truncated",
            "Sandbox Trace Truncated",
            Severity::Medium,
            format!(
                "Sandbox trace dropped {} event(s) because capture limits were reached.",
                trace.dropped_event_count
            ),
            6_u32,
            vec![
                Evidence::heuristic("Sandbox trace was truncated")
                    .with_detail("dropped_events", trace.dropped_event_count.to_string()),
            ],
        ));
    }

    if trace.stop_reason != SandboxStopReason::Completed {
        candidates.push((
            "sandbox.non_completed_run",
            "Sandbox Run Hit Operational Limit",
            Severity::Medium,
            format!(
                "Sandbox run ended with stop_reason={} after {}ms.",
                stop_reason_label(trace.stop_reason),
                trace.elapsed_ms
            ),
            12_u32,
            vec![
                Evidence::heuristic("Sandbox run did not complete normally")
                    .with_detail("stop_reason", stop_reason_label(trace.stop_reason))
                    .with_detail("elapsed_ms", trace.elapsed_ms.to_string()),
            ],
        ));
    }

    let mut remaining = max_score_delta;
    let mut findings = Vec::new();
    for (id, title, severity, reason, score, evidence) in candidates {
        if remaining == 0 {
            break;
        }
        let applied_score = score.min(remaining);
        remaining -= applied_score;

        findings.push(
            Finding::new(
                id,
                title,
                severity,
                "sandbox.dynamic",
                reason,
                applied_score,
            )
            .with_attribution(FindingAttribution::heuristic(Some(
                DetectionFamily::Generic,
            )))
            .with_evidence(evidence),
        );
    }

    findings
}

fn stop_reason_label(reason: SandboxStopReason) -> &'static str {
    match reason {
        SandboxStopReason::Completed => "completed",
        SandboxStopReason::BudgetTimeout => "budget_timeout",
        SandboxStopReason::BudgetStepLimit => "budget_step_limit",
        SandboxStopReason::BudgetMemoryLimit => "budget_memory_limit",
        SandboxStopReason::EventLimitReached => "event_limit_reached",
        SandboxStopReason::EngineError => "engine_error",
    }
}

#[cfg(test)]
mod tests {
    use super::derive_dynamic_findings;
    use crate::domain::{
        SandboxEventKind, SandboxStopReason, SandboxTrace, SandboxTraceEvent, ScanDecision,
        Verdict, VerdictThresholds,
    };
    use std::collections::BTreeMap;

    fn synthetic_trace() -> SandboxTrace {
        SandboxTrace {
            events: vec![
                SandboxTraceEvent {
                    timestamp_ms: 1,
                    kind: SandboxEventKind::ApiCall,
                    target: String::from("CreateProcessW"),
                    arguments: BTreeMap::new(),
                },
                SandboxTraceEvent {
                    timestamp_ms: 2,
                    kind: SandboxEventKind::Syscall,
                    target: String::from("NtWriteVirtualMemory"),
                    arguments: BTreeMap::new(),
                },
            ],
            event_limit: 16,
            dropped_event_count: 2,
            stop_reason: SandboxStopReason::BudgetTimeout,
            elapsed_ms: 120,
        }
    }

    #[test]
    fn emits_no_findings_for_benign_completed_trace() {
        let trace = SandboxTrace {
            events: Vec::new(),
            event_limit: 16,
            dropped_event_count: 0,
            stop_reason: SandboxStopReason::Completed,
            elapsed_ms: 5,
        };

        let findings = derive_dynamic_findings(&trace, 20);
        assert!(findings.is_empty());
    }

    #[test]
    fn caps_dynamic_findings_score_delta() {
        let trace = synthetic_trace();

        let findings = derive_dynamic_findings(&trace, 15);
        let total = findings
            .iter()
            .fold(0_u32, |sum, finding| sum + finding.score);

        assert!(!findings.is_empty());
        assert!(total <= 15);
        assert_eq!(total, 15);
    }

    #[test]
    fn dynamic_findings_can_raise_verdict_within_cap() {
        let trace = synthetic_trace();

        let findings = derive_dynamic_findings(&trace, 20);
        let decision = ScanDecision::from_findings(&findings, &VerdictThresholds::default());

        assert_eq!(decision.total_score, 20);
        assert_eq!(decision.verdict, Verdict::LowRisk);
    }
}
