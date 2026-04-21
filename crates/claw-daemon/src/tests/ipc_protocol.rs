// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::fixture_path;
use crate::runtime::{
    daemon_loop::{DaemonCommandEnvelope, DaemonCommandId, DaemonEventEnvelope, DaemonEventKind},
    ipc::{
        DashboardFamilySummary, DashboardSummary, DashboardTodaySummary,
        DashboardVerdictTrendPoint, FindingDrillDown, IpcBootstrapCapability, IpcBootstrapState,
        IpcCommand, IpcCommandEnvelope, IpcEvent, IpcEventEnvelope, IpcEventKind, IpcJobEventKind,
        IpcJobResult, IpcJobSource, IpcJobStatus, IpcJobSummary, IpcQuarantineCounts,
        IpcRuntimeHealth, IpcScanRequest, IpcSignatureImportResult, IpcYaraEngineCacheState,
        IpcYaraEngineCacheStatus, IpcYaraRuntimeState, IpcYaraRuntimeStatus,
    },
    queue::JobExecutionRecord,
    service::{RecentEventEntry, RecentJobEntry, WorkerCommand, WorkerEvent},
    submission::ScanJobSubmission,
};
use claw_app::api::PolicySettings;
use claw_scanner::{
    api::AppConfig,
    domain::{
        ConfidenceLevel, DetectionEngine, DetectionFamily, EngineConfidence, EngineConfidenceTopic,
        Evidence, FileContext, Finding, FindingAttribution, FindingScope, QuarantineAuditAction,
        QuarantineAuditEntry, QuarantineDetectorSnapshot, QuarantineEntry, QuarantineEntryStatus,
        QuarantineExportResult, QuarantineRescanSnapshot, RulesValidationIssue,
        RulesValidationLevel, RulesValidationReport, SandboxEventKind, SandboxStopReason,
        SandboxTrace, SandboxTraceEvent, SandboxTraceRecord, ScanHistoryEvent,
        ScanHistoryFileRecord, ScanHistoryHashEntry, ScanHistoryIndex, ScanHistoryIssueRecord,
        ScanHistoryPathRecord, ScanHistoryReportType, ScanHistorySearchQuery, ScanHistorySummary,
        ScanIssueKind, ScanReport, ScanTargetReport, Severity, UtcTimestamp, Verdict,
    },
    runtime::{JobId, JobResult, JobSource, JobStatus, JobSummary, ScanRequestOwned},
};
use std::path::{Path, PathBuf};

#[test]
fn ipc_command_envelope_roundtrips_json_and_internal_command() {
    let sample_path = fixture_path("safe/hello.txt");
    let config = AppConfig::default();
    let internal = DaemonCommandEnvelope {
        id: DaemonCommandId(7),
        command: WorkerCommand::Submit {
            submission: ScanJobSubmission {
                request: ScanRequestOwned::Directory {
                    path: sample_path.parent().expect("parent path").to_path_buf(),
                    recursive: true,
                },
                source: JobSource::Watcher,
                config: config.clone(),
                ioc_path: Some(PathBuf::from("/tmp/iocs.txt")),
            },
        },
    };

    let encoded = IpcCommandEnvelope::from(internal)
        .to_json_line()
        .expect("encode");
    let decoded = IpcCommandEnvelope::from_json_line(&encoded).expect("decode");

    assert_eq!(decoded.id, 7);
    match &decoded.command {
        IpcCommand::Submit {
            request,
            source,
            config: decoded_config,
            ioc_path,
        } => {
            assert_eq!(*source, IpcJobSource::Watcher);
            assert_eq!(decoded_config, &config);
            assert_eq!(ioc_path.as_deref(), Some(Path::new("/tmp/iocs.txt")));
            match request {
                IpcScanRequest::Directory { path, recursive } => {
                    assert_eq!(path, sample_path.parent().expect("parent path"));
                    assert!(*recursive);
                }
                other => panic!("expected directory request, got {other:?}"),
            }
        }
        other => panic!("expected submit command, got {other:?}"),
    }

    let restored: DaemonCommandEnvelope = decoded.into();
    assert_eq!(restored.id, DaemonCommandId(7));
    match restored.command {
        WorkerCommand::Submit { submission } => {
            assert_eq!(submission.source, JobSource::Watcher);
            assert_eq!(submission.config, config);
            assert_eq!(
                submission.ioc_path.as_deref(),
                Some(Path::new("/tmp/iocs.txt"))
            );
            match submission.request {
                ScanRequestOwned::Directory { path, recursive } => {
                    assert_eq!(path, sample_path.parent().expect("parent path"));
                    assert!(recursive);
                }
                other => panic!("expected directory request, got {other:?}"),
            }
        }
        other => panic!("expected submit command, got {other:?}"),
    }
}

#[test]
fn ipc_command_envelope_roundtrips_reload_config_command() {
    let mut config = AppConfig::default();
    config.daemon.max_queue_depth = 42;
    config.daemon.recent_jobs_limit = 256;
    config.yara.enabled = false;
    let internal = DaemonCommandEnvelope {
        id: DaemonCommandId(17),
        command: WorkerCommand::ReloadConfig {
            config: config.clone(),
        },
    };

    let encoded = IpcCommandEnvelope::from(internal)
        .to_json_line()
        .expect("encode");
    let decoded = IpcCommandEnvelope::from_json_line(&encoded).expect("decode");

    match decoded.command {
        IpcCommand::ReloadConfig {
            config: decoded_config,
        } => {
            assert_eq!(decoded.id, 17);
            assert_eq!(decoded_config, config);
        }
        other => panic!("expected reload config command, got {other:?}"),
    }
}

#[test]
fn ipc_command_envelope_roundtrips_paginated_recent_queries() {
    let internal = DaemonCommandEnvelope {
        id: DaemonCommandId(23),
        command: WorkerCommand::ListRecent {
            limit: Some(15),
            before_id: Some(120),
        },
    };

    let encoded = IpcCommandEnvelope::from(internal)
        .to_json_line()
        .expect("encode");
    let decoded = IpcCommandEnvelope::from_json_line(&encoded).expect("decode");

    assert_eq!(decoded.id, 23);
    match decoded.command {
        IpcCommand::ListRecent { limit, before_id } => {
            assert_eq!(limit, Some(15));
            assert_eq!(before_id, Some(120));
        }
        other => panic!("expected paginated recent command, got {other:?}"),
    }
}

#[test]
fn ipc_command_envelope_roundtrips_all_command_families() {
    let sample_path = fixture_path("safe/hello.txt");
    let mut config = AppConfig::default();
    config.daemon.max_queue_depth = 33;

    let commands = vec![
        WorkerCommand::Submit {
            submission: ScanJobSubmission {
                request: ScanRequestOwned::File {
                    path: sample_path.clone(),
                },
                source: JobSource::Cli,
                config: config.clone(),
                ioc_path: Some(PathBuf::from("/tmp/iocs.txt")),
            },
        },
        WorkerCommand::Cancel { job_id: JobId(3) },
        WorkerCommand::Tick,
        WorkerCommand::RunUntilIdle,
        WorkerCommand::DrainFinished,
        WorkerCommand::QueryPendingLen,
        WorkerCommand::QueryCapacity,
        WorkerCommand::ListPending,
        WorkerCommand::ListRecent {
            limit: Some(10),
            before_id: Some(50),
        },
        WorkerCommand::ListEvents {
            limit: 20,
            before_id: Some(21),
        },
        WorkerCommand::ReloadConfig {
            config: config.clone(),
        },
        WorkerCommand::LoadAppConfig { path: None },
        WorkerCommand::SaveAppConfig {
            path: PathBuf::from("/tmp/claw.toml"),
            config: config.clone(),
        },
        WorkerCommand::LoadPolicySettings { path: None },
        WorkerCommand::SavePolicySettings {
            path: PathBuf::from("/tmp/policy.toml"),
            settings: PolicySettings {
                allowlist_hashes: vec![String::from(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )],
                allowlist_paths: vec![PathBuf::from("/tmp/allowlisted.bin")],
                dry_run: true,
                quarantine_min_verdict: Verdict::Suspicious,
                alert_min_verdict: Verdict::LowRisk,
            },
        },
        WorkerCommand::QueryStatus { job_id: JobId(7) },
        WorkerCommand::QueryResult { job_id: JobId(8) },
        WorkerCommand::QueryFailure { job_id: JobId(9) },
        WorkerCommand::QueryYaraStatus,
        WorkerCommand::QueryRuntimeHealth,
        WorkerCommand::LoadBootstrapState,
        WorkerCommand::Shutdown,
        WorkerCommand::SubscribeEvents,
        WorkerCommand::ImportSignatureDatabase {
            path: PathBuf::from("/tmp/iocs.txt"),
        },
        WorkerCommand::ValidateRules,
        WorkerCommand::InspectYaraEngineCache,
        WorkerCommand::RefreshYaraEngineCache,
        WorkerCommand::LoadHistoryIndex,
        WorkerCommand::LoadDashboardSummary {
            window_days: Some(14),
        },
        WorkerCommand::SearchHistory {
            query: ScanHistorySearchQuery {
                path: Some(PathBuf::from("/tmp/sample.bin")),
                sha256: Some(String::from("hash-1")),
                verdict: Some(Verdict::Suspicious),
                scanned_from: None,
                scanned_to: None,
                limit: 12,
            },
        },
        WorkerCommand::LoadHistoryEvent {
            scan_id: String::from("scan-1"),
        },
        WorkerCommand::LoadHistoryHashEntry {
            sha256: String::from("hash-1"),
        },
        WorkerCommand::LoadFindingDrillDown {
            scan_id: String::from("scan-1"),
            file_path: PathBuf::from("/tmp/sample.bin"),
            finding_id: String::from("finding-1"),
        },
        WorkerCommand::ListSandboxTracesForScan {
            scan_id: String::from("scan-1"),
            limit: Some(5),
        },
        WorkerCommand::ListSandboxTracesForHash {
            sha256: String::from("hash-1"),
            limit: 5,
        },
        WorkerCommand::ListQuarantineEntries {
            limit: Some(7),
            status: Some(QuarantineEntryStatus::Active),
        },
        WorkerCommand::ListQuarantineAuditEntries {
            artifact_id: Some(String::from("q-1")),
            limit: Some(11),
        },
        WorkerCommand::LoadQuarantineEntry {
            artifact_id: String::from("q-1"),
        },
        WorkerCommand::RestoreQuarantineEntry {
            artifact_id: String::from("q-1"),
            output: Some(PathBuf::from("/tmp/restored.bin")),
        },
        WorkerCommand::ExportQuarantineEntry {
            artifact_id: String::from("q-1"),
            output: None,
        },
        WorkerCommand::DeleteQuarantineEntry {
            artifact_id: String::from("q-1"),
        },
        WorkerCommand::RescanQuarantineEntry {
            artifact_id: String::from("q-1"),
        },
    ];

    for (index, command) in commands.into_iter().enumerate() {
        let id = 100 + u64::try_from(index).expect("command index fits in u64");
        let envelope = DaemonCommandEnvelope {
            id: DaemonCommandId(id),
            command,
        };
        let expected_ipc_command = IpcCommand::from(envelope.command.clone());

        let encoded = IpcCommandEnvelope::from(envelope)
            .to_json_line()
            .expect("encode");
        let decoded = IpcCommandEnvelope::from_json_line(&encoded).expect("decode");

        assert_eq!(decoded.id, id);
        assert_eq!(decoded.command, expected_ipc_command);

        let restored: DaemonCommandEnvelope = decoded.into();
        assert_eq!(restored.id, DaemonCommandId(id));
        assert_eq!(IpcCommand::from(restored.command), expected_ipc_command);
    }
}

#[test]
fn ipc_event_envelope_serializes_result_payload_as_json() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("hello.txt"),
            path: PathBuf::from("/tmp/hello.txt"),
            extension: Some(String::from("txt")),
            size: 11,
        },
        String::from("deadbeef"),
        Vec::new(),
    );
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(12),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::Result {
                job_id: JobId(3),
                result: Some(JobResult::File(report)),
            },
        },
    };

    let encoded = IpcEventEnvelope::try_from(internal)
        .expect("convert")
        .to_json_line()
        .expect("encode");
    let decoded = IpcEventEnvelope::from_json_line(&encoded).expect("decode");
    let rendered = serde_json::to_value(&decoded).expect("json");

    assert_eq!(decoded.command_id, 12);
    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::Result { job_id, result } => {
                assert_eq!(job_id, 3);
                let result = result.expect("serialized result should exist");
                match result {
                    IpcJobResult::File(report) => {
                        assert_eq!(report.file.name, "hello.txt");
                        assert_eq!(report.file.path, PathBuf::from("/tmp/hello.txt"));
                    }
                    other => panic!("expected file result, got {other:?}"),
                }
                assert_eq!(rendered["kind"]["event"]["result"]["result_type"], "file");
                assert_eq!(
                    rendered["kind"]["event"]["result"]["result"]["file"]["name"],
                    "hello.txt"
                );
            }
            other => panic!("expected result event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_execution_record_status() {
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(21),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::TickComplete {
                record: Some(JobExecutionRecord {
                    job_id: JobId(9),
                    status: JobStatus::Cancelled,
                }),
            },
        },
    };

    let decoded = IpcEventEnvelope::from_json_line(
        &IpcEventEnvelope::try_from(internal)
            .expect("convert")
            .to_json_line()
            .expect("encode"),
    )
    .expect("decode");

    assert_eq!(decoded.command_id, 21);
    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::TickComplete { record } => {
                let record = record.expect("execution record should exist");
                assert_eq!(record.job_id, 9);
                assert_eq!(record.status, IpcJobStatus::Cancelled);
            }
            other => panic!("expected tick complete event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_job_summaries() {
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(32),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::RecentJobs {
                jobs: vec![RecentJobEntry {
                    cursor_id: Some(91),
                    summary: JobSummary {
                        job_id: JobId(4),
                        status: JobStatus::Finished,
                        request: ScanRequestOwned::File {
                            path: fixture_path("safe/hello.txt"),
                        },
                        source: JobSource::Cli,
                        submitted_at: claw_scanner::domain::UtcTimestamp::from_rfc3339(
                            "2026-03-25T10:00:00.000Z",
                        )
                        .expect("timestamp"),
                    },
                }],
            },
        },
    };

    let decoded = IpcEventEnvelope::from_json_line(
        &IpcEventEnvelope::try_from(internal)
            .expect("convert")
            .to_json_line()
            .expect("encode"),
    )
    .expect("decode");

    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::RecentJobs { jobs } => {
                assert_eq!(jobs.len(), 1);
                assert_eq!(jobs[0].cursor_id, Some(91));
                assert_eq!(jobs[0].job_id, 4);
                assert_eq!(jobs[0].status, IpcJobStatus::Finished);
                assert_eq!(jobs[0].source, IpcJobSource::Cli);
                assert!(matches!(jobs[0].request, IpcScanRequest::File { .. }));
                assert_eq!(jobs[0].submitted_at.as_str(), "2026-03-25T10:00:00.000Z");
            }
            other => panic!("expected recent jobs event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_lifecycle_events() {
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(37),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::RecentEvents {
                events: vec![RecentEventEntry {
                    cursor_id: Some(44),
                    event: crate::runtime::queue::JobLifecycleEvent {
                        kind: crate::runtime::queue::JobEventKind::Finished,
                        observed_at: claw_scanner::domain::UtcTimestamp::from_rfc3339(
                            "2026-04-14T20:20:00.000Z",
                        )
                        .expect("timestamp"),
                        job_id: Some(JobId(11)),
                        source: Some(JobSource::Cli),
                        request: Some(ScanRequestOwned::File {
                            path: fixture_path("safe/hello.txt"),
                        }),
                        detail: None,
                    },
                }],
            },
        },
    };

    let decoded = IpcEventEnvelope::from_json_line(
        &IpcEventEnvelope::try_from(internal)
            .expect("convert")
            .to_json_line()
            .expect("encode"),
    )
    .expect("decode");

    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::RecentEvents { events } => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].cursor_id, Some(44));
                assert_eq!(events[0].kind, IpcJobEventKind::Finished);
                assert_eq!(events[0].job_id, Some(11));
                assert_eq!(events[0].source, Some(IpcJobSource::Cli));
                assert_eq!(events[0].observed_at.as_str(), "2026-04-14T20:20:00.000Z");
                assert!(matches!(
                    events[0].request,
                    Some(IpcScanRequest::File { .. })
                ));
            }
            other => panic!("expected recent events event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_actions_dispatched_lifecycle_event() {
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(39),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::RecentEvents {
                events: vec![RecentEventEntry {
                    cursor_id: Some(45),
                    event: crate::runtime::queue::JobLifecycleEvent {
                        kind: crate::runtime::queue::JobEventKind::ActionsDispatched,
                        observed_at: claw_scanner::domain::UtcTimestamp::from_rfc3339(
                            "2026-04-14T20:21:00.000Z",
                        )
                        .expect("timestamp"),
                        job_id: Some(JobId(11)),
                        source: Some(JobSource::DaemonApi),
                        request: Some(ScanRequestOwned::File {
                            path: fixture_path("safe/abc.bin"),
                        }),
                        detail: Some(String::from("dry_run=true planned_actions=2")),
                    },
                }],
            },
        },
    };

    let decoded = IpcEventEnvelope::from_json_line(
        &IpcEventEnvelope::try_from(internal)
            .expect("convert")
            .to_json_line()
            .expect("encode"),
    )
    .expect("decode");

    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::RecentEvents { events } => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].cursor_id, Some(45));
                assert_eq!(events[0].kind, IpcJobEventKind::ActionsDispatched);
                assert_eq!(events[0].job_id, Some(11));
                assert_eq!(events[0].source, Some(IpcJobSource::DaemonApi));
                assert_eq!(events[0].observed_at.as_str(), "2026-04-14T20:21:00.000Z");
                assert_eq!(
                    events[0].detail.as_deref(),
                    Some("dry_run=true planned_actions=2")
                );
                assert!(matches!(
                    events[0].request,
                    Some(IpcScanRequest::File { .. })
                ));
            }
            other => panic!("expected recent events event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_config_reloaded_event() {
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(58),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::ConfigReloaded {
                max_queue_depth: 16,
                recent_jobs_limit: 64,
                yara_status: crate::runtime::yara_runtime::YaraRuntimeStatus {
                    enabled: false,
                    rules_path: PathBuf::from("/tmp/rules"),
                    state: crate::runtime::yara_runtime::YaraRuntimeState::Disabled,
                    compile_attempts: 0,
                    files_tracked: 0,
                    last_error: None,
                },
            },
        },
    };

    let decoded = IpcEventEnvelope::from_json_line(
        &IpcEventEnvelope::try_from(internal)
            .expect("convert")
            .to_json_line()
            .expect("encode"),
    )
    .expect("decode");

    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::ConfigReloaded {
                max_queue_depth,
                recent_jobs_limit,
                yara_status,
            } => {
                assert_eq!(max_queue_depth, 16);
                assert_eq!(recent_jobs_limit, 64);
                assert_eq!(yara_status.state, IpcYaraRuntimeState::Disabled);
            }
            other => panic!("expected config reloaded event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_yara_runtime_status() {
    let internal = DaemonEventEnvelope {
        command_id: DaemonCommandId(41),
        kind: DaemonEventKind::Completed {
            event: WorkerEvent::YaraStatus {
                status: crate::runtime::yara_runtime::YaraRuntimeStatus {
                    enabled: true,
                    rules_path: PathBuf::from("/tmp/rules"),
                    state: crate::runtime::yara_runtime::YaraRuntimeState::Failed,
                    compile_attempts: 2,
                    files_tracked: 3,
                    last_error: Some(String::from("rule validation failed")),
                },
            },
        },
    };

    let decoded = IpcEventEnvelope::from_json_line(
        &IpcEventEnvelope::try_from(internal)
            .expect("convert")
            .to_json_line()
            .expect("encode"),
    )
    .expect("decode");

    match decoded.kind {
        IpcEventKind::Completed { event } => match event {
            IpcEvent::YaraStatus { status } => {
                assert!(status.enabled);
                assert_eq!(status.rules_path, PathBuf::from("/tmp/rules"));
                assert_eq!(status.state, IpcYaraRuntimeState::Failed);
                assert_eq!(status.compile_attempts, 2);
                assert_eq!(status.files_tracked, 3);
                assert_eq!(status.last_error.as_deref(), Some("rule validation failed"));
            }
            other => panic!("expected yara status event, got {other:?}"),
        },
        other => panic!("expected completed event kind, got {other:?}"),
    }
}

#[test]
fn ipc_event_envelope_roundtrips_history_and_quarantine_events() {
    let history_index = ScanHistoryIndex::default();
    let history_event = sample_history_event();
    let history_hash_entry = sample_history_hash_entry();
    let quarantine_entry = sample_quarantine_entry();
    let signature_import_result = IpcSignatureImportResult {
        source_path: String::from("/tmp/iocs.txt"),
        imported_sha256_count: 1,
        replaced_sha256_count: 0,
    };
    let rules_report = RulesValidationReport {
        root_path: String::from("/tmp/rules"),
        files_checked: 2,
        rules_found: 1,
        namespaces: vec![String::from("generic")],
        issues: vec![RulesValidationIssue {
            level: RulesValidationLevel::Warning,
            path: String::from("/tmp/rules/generic/example.yar"),
            message: String::from("example warning"),
        }],
    };
    let yara_cache_status = IpcYaraEngineCacheStatus {
        rules_path: PathBuf::from("/tmp/rules"),
        state: IpcYaraEngineCacheState::Loaded,
        compile_attempts: 2,
        files_tracked: 3,
        last_error: None,
    };
    let sandbox_trace = sample_sandbox_trace();
    let scan_target_report = sample_scan_target_report();
    let export_result = QuarantineExportResult {
        artifact_id: String::from("q-1"),
        export_directory: PathBuf::from("/tmp/export"),
        artifact_path: PathBuf::from("/tmp/export/q-1.bin"),
        manifest_path: PathBuf::from("/tmp/export/q-1.json"),
    };
    let quarantine_audit = QuarantineAuditEntry {
        cursor_id: Some(9),
        artifact_id: String::from("q-1"),
        action: QuarantineAuditAction::Exported,
        observed_at: UtcTimestamp::from_rfc3339("2026-04-17T10:15:30.123Z".to_string())
            .expect("timestamp"),
        detail: Some(String::from(
            "export_directory=/tmp/export artifact_path=/tmp/export/q-1.bin manifest_path=/tmp/export/q-1.json",
        )),
    };

    let events = vec![
        WorkerEvent::HistoryIndex {
            index: history_index,
        },
        WorkerEvent::AppConfigLoaded {
            path: None,
            config: AppConfig::default(),
        },
        WorkerEvent::AppConfigSaved {
            path: PathBuf::from("/tmp/claw.toml"),
        },
        WorkerEvent::PolicySettingsLoaded {
            path: None,
            settings: PolicySettings {
                allowlist_hashes: vec![String::from(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )],
                allowlist_paths: vec![PathBuf::from("/tmp/allowlisted.bin")],
                dry_run: true,
                quarantine_min_verdict: Verdict::Suspicious,
                alert_min_verdict: Verdict::LowRisk,
            },
        },
        WorkerEvent::PolicySettingsSaved {
            path: PathBuf::from("/tmp/policy.toml"),
        },
        WorkerEvent::HistoryEvent {
            scan_id: String::from("scan-1"),
            event: Some(history_event),
        },
        WorkerEvent::HistoryHashEntry {
            sha256: String::from("hash-1"),
            entry: Some(history_hash_entry),
        },
        WorkerEvent::SandboxTracesForScan {
            scan_id: String::from("scan-1"),
            traces: vec![sandbox_trace.clone()],
        },
        WorkerEvent::SandboxTracesForHash {
            sha256: String::from("hash-1"),
            traces: vec![],
        },
        WorkerEvent::BootstrapState {
            state: sample_bootstrap_state(),
        },
        WorkerEvent::ShutdownRequested,
        WorkerEvent::SignatureDatabaseImported {
            result: claw_app::api::SignatureImportResult {
                source_path: signature_import_result.source_path.clone(),
                imported_sha256_count: signature_import_result.imported_sha256_count,
                replaced_sha256_count: signature_import_result.replaced_sha256_count,
            },
        },
        WorkerEvent::RulesValidated {
            report: rules_report.clone(),
        },
        WorkerEvent::YaraEngineCacheInspected {
            status: Some(claw_scanner::api::YaraEngineCacheStatus {
                rules_path: PathBuf::from("/tmp/rules"),
                state: claw_scanner::api::YaraEngineCacheState::Loaded,
                compile_attempts: 2,
                files_tracked: 3,
                last_error: None,
            }),
        },
        WorkerEvent::YaraEngineCacheRefreshed {
            status: Some(claw_scanner::api::YaraEngineCacheStatus {
                rules_path: PathBuf::from("/tmp/rules"),
                state: claw_scanner::api::YaraEngineCacheState::Loaded,
                compile_attempts: 2,
                files_tracked: 3,
                last_error: None,
            }),
        },
        WorkerEvent::DashboardSummary {
            summary: sample_dashboard_summary(),
        },
        WorkerEvent::HistorySearchResults {
            events: vec![sample_history_event()],
        },
        WorkerEvent::FindingDrillDown {
            drill_down: sample_finding_drill_down(),
        },
        WorkerEvent::QuarantineEntries {
            entries: vec![quarantine_entry.clone()],
        },
        WorkerEvent::QuarantineAuditEntries {
            artifact_id: Some(String::from("q-1")),
            entries: vec![quarantine_audit],
        },
        WorkerEvent::QuarantineLoaded {
            artifact_id: String::from("q-1"),
            entry: Some(quarantine_entry.clone()),
        },
        WorkerEvent::QuarantineRestored {
            artifact_id: String::from("q-1"),
            path: PathBuf::from("/tmp/restored.bin"),
        },
        WorkerEvent::QuarantineExported {
            artifact_id: String::from("q-1"),
            result: export_result,
        },
        WorkerEvent::QuarantineDeleted {
            artifact_id: String::from("q-1"),
            entry: quarantine_entry.clone(),
        },
        WorkerEvent::QuarantineRescanned {
            artifact_id: String::from("q-1"),
            report: scan_target_report,
        },
    ];

    for (index, event) in events.into_iter().enumerate() {
        let envelope = DaemonEventEnvelope {
            command_id: DaemonCommandId(200 + u64::try_from(index).expect("index fits in u64")),
            kind: DaemonEventKind::Completed { event },
        };

        let decoded = IpcEventEnvelope::from_json_line(
            &IpcEventEnvelope::try_from(envelope)
                .expect("convert")
                .to_json_line()
                .expect("encode"),
        )
        .expect("decode");

        match decoded.kind {
            IpcEventKind::Completed { event } => match event {
                IpcEvent::HistoryIndex { index } => {
                    assert_eq!(index.version, 1);
                    assert_eq!(index.scan_count, 0);
                }
                IpcEvent::AppConfigLoaded { path, config } => {
                    assert_eq!(path, None);
                    assert_eq!(config, AppConfig::default());
                }
                IpcEvent::AppConfigSaved { path } => {
                    assert_eq!(path, PathBuf::from("/tmp/claw.toml"));
                }
                IpcEvent::PolicySettingsLoaded { path, settings } => {
                    assert_eq!(path, None);
                    assert!(settings.dry_run);
                }
                IpcEvent::PolicySettingsSaved { path } => {
                    assert_eq!(path, PathBuf::from("/tmp/policy.toml"));
                }
                IpcEvent::HistoryEvent { scan_id, event } => {
                    assert_eq!(scan_id, "scan-1");
                    assert!(event.is_some());
                }
                IpcEvent::HistoryHashEntry { sha256, entry } => {
                    assert_eq!(sha256, "hash-1");
                    assert!(entry.is_some());
                }
                IpcEvent::FindingDrillDown { drill_down } => {
                    assert_eq!(drill_down.scan_id, "scan-1");
                    assert_eq!(drill_down.finding.id, "finding-1");
                    assert_eq!(drill_down.engine_confidence.len(), 1);
                }
                IpcEvent::SandboxTracesForScan { scan_id, traces } => {
                    assert_eq!(scan_id, "scan-1");
                    assert_eq!(traces.len(), 1);
                }
                IpcEvent::SandboxTracesForHash { sha256, traces } => {
                    assert_eq!(sha256, "hash-1");
                    assert!(traces.is_empty());
                }
                IpcEvent::BootstrapState { state } => {
                    assert_eq!(state.capabilities, bootstrap_capabilities());
                    assert_eq!(state.runtime_health.pending_jobs, 4);
                    assert_eq!(state.dashboard_summary.window_days, 7);
                    assert_eq!(state.history_index.version, 1);
                    assert_eq!(state.recent_jobs.len(), 1);
                    assert_eq!(state.quarantine_counts.active, 1);
                }
                IpcEvent::ShutdownRequested => {}
                IpcEvent::SignatureDatabaseImported { result } => {
                    assert_eq!(result, signature_import_result);
                }
                IpcEvent::RulesValidated { report } => {
                    assert_eq!(report, rules_report);
                }
                IpcEvent::YaraEngineCacheInspected { status } => {
                    let status = status.as_ref().expect("cache status");
                    assert_eq!(status, &yara_cache_status);
                }
                IpcEvent::YaraEngineCacheRefreshed { status } => {
                    let status = status.as_ref().expect("cache status");
                    assert_eq!(status, &yara_cache_status);
                }
                IpcEvent::DashboardSummary { summary } => {
                    assert_eq!(summary.window_days, 7);
                    assert_eq!(summary.today.scan_count, 2);
                    assert_eq!(summary.findings_by_family.len(), 3);
                }
                IpcEvent::HistorySearchResults { events } => {
                    assert_eq!(events.len(), 1);
                    assert_eq!(events[0].scan_id, "scan-1");
                }
                IpcEvent::QuarantineEntries { entries } => {
                    assert_eq!(entries.len(), 1);
                }
                IpcEvent::QuarantineAuditEntries {
                    artifact_id,
                    entries,
                } => {
                    assert_eq!(artifact_id.as_deref(), Some("q-1"));
                    assert_eq!(entries.len(), 1);
                    assert_eq!(entries[0].action, QuarantineAuditAction::Exported);
                }
                IpcEvent::QuarantineLoaded { artifact_id, entry } => {
                    assert_eq!(artifact_id, "q-1");
                    assert!(entry.is_some());
                }
                IpcEvent::QuarantineRestored { artifact_id, path } => {
                    assert_eq!(artifact_id, "q-1");
                    assert_eq!(path, PathBuf::from("/tmp/restored.bin"));
                }
                IpcEvent::QuarantineExported {
                    artifact_id,
                    result,
                } => {
                    assert_eq!(artifact_id, "q-1");
                    assert_eq!(result, sample_quarantine_export_result());
                }
                IpcEvent::QuarantineDeleted { artifact_id, entry } => {
                    assert_eq!(artifact_id, "q-1");
                    assert_eq!(entry.artifact_id, "q-1");
                }
                IpcEvent::QuarantineRescanned {
                    artifact_id,
                    report,
                } => {
                    assert_eq!(artifact_id, "q-1");
                    assert!(matches!(report, ScanTargetReport::SingleFile(_)));
                }
                other => panic!("unexpected event returned from roundtrip: {other:?}"),
            },
            other => panic!("expected completed event kind, got {other:?}"),
        }
    }
}

fn sample_history_event() -> ScanHistoryEvent {
    let timestamp = UtcTimestamp::from_rfc3339("2026-04-17T10:15:30.123Z").expect("timestamp");

    ScanHistoryEvent {
        scan_id: String::from("scan-1"),
        scanned_at: timestamp,
        target_path: PathBuf::from("/tmp/sample.bin"),
        recursive: false,
        report_type: ScanHistoryReportType::SingleFile,
        files: vec![ScanHistoryFileRecord {
            sha256: String::from("hash-1"),
            path: PathBuf::from("/tmp/sample.bin"),
            size: 123,
            verdict: Verdict::Clean,
            total_score: 0,
            detector_ids: vec![],
            finding_ids: vec![],
        }],
        issues: vec![ScanHistoryIssueRecord {
            path: PathBuf::from("/tmp/sample.bin"),
            kind: ScanIssueKind::Skipped,
            message: String::from("sandbox disabled"),
        }],
        summary: ScanHistorySummary {
            total_files: 1,
            files_with_findings: 0,
            batch_findings: 0,
            total_score: 0,
            highest_score: 0,
            skipped: 1,
            errors: 0,
        },
    }
}

fn sample_history_hash_entry() -> ScanHistoryHashEntry {
    let timestamp = UtcTimestamp::from_rfc3339("2026-04-17T10:15:30.123Z").expect("timestamp");

    ScanHistoryHashEntry {
        sha256: String::from("hash-1"),
        first_seen: timestamp.clone(),
        last_seen: timestamp.clone(),
        observation_count: 2,
        latest_verdict: Verdict::Clean,
        latest_score: 0,
        latest_size: 123,
        latest_detector_ids: vec![],
        latest_finding_ids: vec![],
        last_scan_id: String::from("scan-1"),
        path_history: vec![ScanHistoryPathRecord {
            path: PathBuf::from("/tmp/sample.bin"),
            is_virtual: false,
            first_seen: timestamp.clone(),
            last_seen: timestamp,
            observations: 2,
        }],
    }
}

fn sample_dashboard_summary() -> DashboardSummary {
    DashboardSummary {
        generated_at: UtcTimestamp::from_rfc3339("2026-04-18T10:15:30.123Z").expect("timestamp"),
        window_days: 7,
        today: DashboardTodaySummary {
            scan_count: 2,
            file_count: 3,
            files_with_findings: 2,
            finding_count: 3,
            total_score: 35,
            latest_scan_at: Some(
                UtcTimestamp::from_rfc3339("2026-04-18T09:15:30.123Z").expect("timestamp"),
            ),
        },
        findings_by_family: vec![
            DashboardFamilySummary {
                family: claw_scanner::domain::DetectionFamily::Archive,
                finding_count: 1,
            },
            DashboardFamilySummary {
                family: claw_scanner::domain::DetectionFamily::Generic,
                finding_count: 1,
            },
            DashboardFamilySummary {
                family: claw_scanner::domain::DetectionFamily::PortableExecutable,
                finding_count: 1,
            },
        ],
        verdict_trend: vec![DashboardVerdictTrendPoint {
            date: String::from("2026-04-18"),
            clean: 1,
            low_risk: 0,
            suspicious: 1,
            malicious: 0,
        }],
    }
}

fn bootstrap_capabilities() -> Vec<IpcBootstrapCapability> {
    vec![
        IpcBootstrapCapability::FirstRunSetup,
        IpcBootstrapCapability::PolicySettings,
        IpcBootstrapCapability::RuntimeHealth,
        IpcBootstrapCapability::DashboardSummary,
        IpcBootstrapCapability::HistorySearch,
        IpcBootstrapCapability::FindingDrillDown,
        IpcBootstrapCapability::QuarantineReview,
        IpcBootstrapCapability::EventStream,
    ]
}

fn sample_bootstrap_state() -> IpcBootstrapState {
    let captured_at = UtcTimestamp::from_rfc3339("2026-04-19T10:15:30.123Z").expect("timestamp");

    IpcBootstrapState {
        captured_at: captured_at.clone(),
        capabilities: bootstrap_capabilities(),
        runtime_health: IpcRuntimeHealth {
            pending_jobs: 4,
            max_queue_depth: 8,
            remaining_capacity: 4,
            yara_status: IpcYaraRuntimeStatus {
                enabled: true,
                rules_path: PathBuf::from("/tmp/rules"),
                state: IpcYaraRuntimeState::Loaded,
                compile_attempts: 1,
                files_tracked: 2,
                last_error: None,
            },
        },
        dashboard_summary: sample_dashboard_summary(),
        history_index: ScanHistoryIndex::default(),
        recent_jobs: vec![IpcJobSummary {
            cursor_id: Some(3),
            job_id: 17,
            status: IpcJobStatus::Finished,
            request: IpcScanRequest::File {
                path: PathBuf::from("/tmp/sample.bin"),
            },
            source: IpcJobSource::Cli,
            submitted_at: captured_at,
        }],
        quarantine_counts: IpcQuarantineCounts {
            active: 1,
            restored: 2,
            deleted: 3,
            total: 6,
        },
    }
}

fn sample_finding_drill_down() -> FindingDrillDown {
    FindingDrillDown {
        scan_id: String::from("scan-1"),
        scanned_at: UtcTimestamp::from_rfc3339("2026-04-18T10:15:30.123Z").expect("timestamp"),
        target_path: PathBuf::from("/tmp/sample.bin"),
        report_type: ScanHistoryReportType::SingleFile,
        file: ScanHistoryFileRecord {
            sha256: String::from("sample-sha"),
            path: PathBuf::from("/tmp/sample.bin"),
            size: 123,
            verdict: Verdict::Suspicious,
            total_score: 44,
            detector_ids: vec![String::from("heuristic.tests")],
            finding_ids: vec![String::from("finding-1")],
        },
        finding: Finding::new(
            "finding-1",
            "suspicious sample",
            Severity::High,
            "heuristic.tests",
            "matches heuristic",
            44,
        )
        .with_attribution(FindingAttribution {
            engine: DetectionEngine::Heuristic,
            scope: FindingScope::Payload,
            family: Some(DetectionFamily::Generic),
        })
        .with_evidence(vec![
            Evidence::heuristic("process launch").with_detail("command", "powershell -enc ..."),
        ]),
        engine_confidence: vec![EngineConfidence {
            engine: DetectionEngine::Heuristic,
            topic: EngineConfidenceTopic::ScriptDownloaderChain,
            family: DetectionFamily::Generic,
            confidence: ConfidenceLevel::Medium,
            reason: String::from("heuristic signals line up"),
            matched_findings: vec![String::from("finding-1")],
        }],
    }
}

fn sample_quarantine_entry() -> QuarantineEntry {
    let timestamp = UtcTimestamp::from_rfc3339("2026-04-17T10:15:30.123Z").expect("timestamp");

    QuarantineEntry {
        artifact_id: String::from("q-1"),
        status: QuarantineEntryStatus::Active,
        original_path: PathBuf::from("/tmp/sample.bin"),
        original_name: String::from("sample.bin"),
        original_extension: Some(String::from("bin")),
        original_size: 123,
        quarantined_path: PathBuf::from("/var/lib/claw/q-1.bin"),
        sha256: String::from("hash-1"),
        stored_at: timestamp.clone(),
        restored_at: None,
        deleted_at: None,
        total_score: 12,
        verdict: Verdict::Suspicious,
        detector_snapshot: QuarantineDetectorSnapshot {
            finding_count: 1,
            detector_ids: vec![String::from("detector-1")],
            finding_ids: vec![String::from("finding-1")],
        },
        last_rescan: Some(QuarantineRescanSnapshot {
            rescanned_at: timestamp,
            verdict: Verdict::LowRisk,
            total_score: 3,
            detector_ids: vec![],
            finding_ids: vec![],
        }),
        findings: vec![],
    }
}

fn sample_sandbox_trace() -> SandboxTraceRecord {
    let timestamp = UtcTimestamp::from_rfc3339("2026-04-17T10:15:30.123Z").expect("timestamp");

    SandboxTraceRecord {
        scan_id: String::from("scan-1"),
        sha256: String::from("hash-1"),
        recorded_at: timestamp,
        trace: SandboxTrace {
            events: vec![SandboxTraceEvent {
                timestamp_ms: 1,
                kind: SandboxEventKind::ApiCall,
                target: String::from("CreateFileW"),
                arguments: Default::default(),
            }],
            event_limit: 16,
            dropped_event_count: 0,
            stop_reason: SandboxStopReason::Completed,
            elapsed_ms: 5,
        },
    }
}

fn sample_scan_target_report() -> ScanTargetReport {
    ScanTargetReport::SingleFile(ScanReport::from_parts(
        FileContext {
            name: String::from("sample.bin"),
            path: PathBuf::from("/tmp/sample.bin"),
            extension: Some(String::from("bin")),
            size: 123,
        },
        String::from("hash-1"),
        Vec::new(),
    ))
}

fn sample_quarantine_export_result() -> QuarantineExportResult {
    QuarantineExportResult {
        artifact_id: String::from("q-1"),
        export_directory: PathBuf::from("/tmp/export"),
        artifact_path: PathBuf::from("/tmp/export/q-1.bin"),
        manifest_path: PathBuf::from("/tmp/export/q-1.json"),
    }
}
