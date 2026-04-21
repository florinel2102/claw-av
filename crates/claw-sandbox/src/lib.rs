// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxBudget {
    pub max_duration: Duration,
    pub max_steps: u64,
    pub max_memory_bytes: u64,
}

impl Default for SandboxBudget {
    fn default() -> Self {
        Self {
            max_duration: Duration::from_millis(1_500),
            max_steps: 250_000,
            max_memory_bytes: 128 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxTarget {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEventKind {
    ApiCall,
    Syscall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxEvent {
    pub timestamp_ms: u128,
    pub kind: SandboxEventKind,
    pub target: String,
    pub arguments: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStopReason {
    Completed,
    BudgetTimeout,
    BudgetStepLimit,
    BudgetMemoryLimit,
    EventLimitReached,
    EngineError,
}

impl Default for SandboxStopReason {
    fn default() -> Self {
        Self::Completed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxTrace {
    pub events: Vec<SandboxEvent>,
    pub event_limit: usize,
    pub dropped_event_count: usize,
    pub stop_reason: SandboxStopReason,
    pub elapsed_ms: u128,
}

impl Default for SandboxTrace {
    fn default() -> Self {
        Self::new(256)
    }
}

impl SandboxTrace {
    pub fn new(event_limit: usize) -> Self {
        Self {
            events: Vec::new(),
            event_limit,
            dropped_event_count: 0,
            stop_reason: SandboxStopReason::Completed,
            elapsed_ms: 0,
        }
    }

    pub fn record_event(&mut self, event: SandboxEvent) {
        if self.events.len() < self.event_limit {
            self.events.push(event);
            return;
        }

        self.dropped_event_count = self.dropped_event_count.saturating_add(1);
        self.stop_reason = SandboxStopReason::EventLimitReached;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SandboxResult {
    pub trace: SandboxTrace,
    pub score_delta: u16,
}

pub trait SandboxEngine {
    fn analyze(&self, target: &SandboxTarget, budget: &SandboxBudget) -> SandboxResult;
}

#[derive(Debug, Clone, Default)]
pub struct NoopSandboxEngine;

impl SandboxEngine for NoopSandboxEngine {
    fn analyze(&self, _target: &SandboxTarget, _budget: &SandboxBudget) -> SandboxResult {
        SandboxResult::default()
    }
}

#[cfg(feature = "unicorn")]
#[derive(Debug, Clone, Default)]
pub struct UnicornSandboxEngine;

#[cfg(feature = "unicorn")]
impl SandboxEngine for UnicornSandboxEngine {
    fn analyze(&self, _target: &SandboxTarget, _budget: &SandboxBudget) -> SandboxResult {
        let mut trace = SandboxTrace::new(1);
        trace.record_event(SandboxEvent {
            timestamp_ms: 0,
            kind: SandboxEventKind::ApiCall,
            target: String::from("unicorn.integration_probe"),
            arguments: BTreeMap::from([(
                String::from("status"),
                String::from("skeleton_adapter_not_executing_emulation"),
            )]),
        });
        trace.stop_reason = SandboxStopReason::EngineError;

        SandboxResult {
            trace,
            score_delta: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NoopSandboxEngine, SandboxBudget, SandboxEngine, SandboxEvent, SandboxEventKind,
        SandboxStopReason, SandboxTarget, SandboxTrace,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[test]
    fn noop_engine_returns_empty_trace_and_no_score_delta() {
        let engine = NoopSandboxEngine;
        let target = SandboxTarget {
            path: PathBuf::from("/tmp/sample.bin"),
            sha256: String::from("abc123"),
        };

        let result = engine.analyze(&target, &SandboxBudget::default());

        assert_eq!(result.trace.events.len(), 0);
        assert_eq!(result.trace.stop_reason, SandboxStopReason::Completed);
        assert_eq!(result.trace.dropped_event_count, 0);
        assert_eq!(result.trace.elapsed_ms, 0);
        assert_eq!(result.score_delta, 0);
    }

    #[test]
    fn records_event_limit_and_marks_trace_as_truncated() {
        let mut trace = SandboxTrace::new(2);
        trace.record_event(SandboxEvent {
            timestamp_ms: 1,
            kind: SandboxEventKind::ApiCall,
            target: String::from("CreateProcessW"),
            arguments: BTreeMap::new(),
        });
        trace.record_event(SandboxEvent {
            timestamp_ms: 2,
            kind: SandboxEventKind::Syscall,
            target: String::from("NtWriteVirtualMemory"),
            arguments: BTreeMap::new(),
        });
        trace.record_event(SandboxEvent {
            timestamp_ms: 3,
            kind: SandboxEventKind::ApiCall,
            target: String::from("URLDownloadToFileW"),
            arguments: BTreeMap::new(),
        });

        assert_eq!(trace.events.len(), 2);
        assert_eq!(trace.dropped_event_count, 1);
        assert_eq!(trace.stop_reason, SandboxStopReason::EventLimitReached);
    }

    #[test]
    fn serializes_trace_with_stable_argument_ordering() {
        let mut arguments = BTreeMap::new();
        arguments.insert(String::from("path"), String::from("[redacted]"));
        arguments.insert(String::from("url"), String::from("[redacted]"));

        let mut trace = SandboxTrace::new(8);
        trace.record_event(SandboxEvent {
            timestamp_ms: 12,
            kind: SandboxEventKind::ApiCall,
            target: String::from("URLDownloadToFileW"),
            arguments,
        });

        let serialized = serde_json::to_string(&trace).expect("serialize sandbox trace");

        assert_eq!(
            serialized,
            "{\"events\":[{\"timestamp_ms\":12,\"kind\":\"api_call\",\"target\":\"URLDownloadToFileW\",\"arguments\":{\"path\":\"[redacted]\",\"url\":\"[redacted]\"}}],\"event_limit\":8,\"dropped_event_count\":0,\"stop_reason\":\"completed\",\"elapsed_ms\":0}"
        );
    }

    #[cfg(feature = "unicorn")]
    #[test]
    fn unicorn_skeleton_engine_reports_controlled_engine_error_trace() {
        let engine = super::UnicornSandboxEngine;
        let target = SandboxTarget {
            path: PathBuf::from("/tmp/sample.bin"),
            sha256: String::from("abc123"),
        };

        let result = engine.analyze(&target, &SandboxBudget::default());

        assert_eq!(result.score_delta, 0);
        assert_eq!(result.trace.events.len(), 1);
        assert_eq!(result.trace.stop_reason, SandboxStopReason::EngineError);
        assert_eq!(result.trace.events[0].target, "unicorn.integration_probe");
    }
}
