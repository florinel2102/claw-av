// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod blocking;
mod client;
mod error;
mod session;

pub use blocking::BlockingClient;
pub use client::Client;
pub use error::{ClientError, Result};
pub use session::{
    BootstrapSession, DaemonStartupDecision, DaemonStartupFailure, DaemonStartupFailureKind,
    DaemonStartupPolicy, DaemonStartupStage,
};

pub use claw_core::api::AppConfig;
pub use claw_daemon::transport::EventSubscription;
pub use claw_ipc::{
    DashboardFamilySummary, DashboardSummary, DashboardTodaySummary, DashboardVerdictTrendPoint,
    FindingDrillDown, IpcBootstrapCapability, IpcBootstrapState, IpcCommand, IpcCommandEnvelope,
    IpcEvent, IpcEventEnvelope, IpcEventKind, IpcJobEventKind, IpcJobExecutionRecord, IpcJobResult,
    IpcJobSource, IpcJobStatus, IpcJobSummary, IpcQuarantineCounts, IpcRuntimeHealth,
    IpcScanProgress, IpcScanProgressPhase, IpcScanRequest, IpcSignatureImportResult,
    IpcStreamEnvelope, IpcStreamEvent, IpcYaraEngineCacheStatus, IpcYaraRuntimeStatus,
    QuarantineEntry, QuarantineEntryStatus, QuarantineExportResult, RulesValidationReport,
    ScanHistoryEvent, ScanHistoryHashEntry, ScanHistoryIndex, ScanHistorySearchQuery,
    ScanTargetReport,
};
