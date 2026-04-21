use claw_core::api::AppConfig;
use claw_core::domain::{
    FileContext, QuarantineAuditAction, QuarantineAuditEntry, QuarantineDetectorSnapshot,
    QuarantineEntry, QuarantineEntryStatus, QuarantineRescanSnapshot, RulesValidationIssue,
    RulesValidationLevel, RulesValidationReport, SandboxEventKind, ScanHistoryEvent,
    ScanHistoryFileRecord, ScanHistoryHashEntry, ScanHistoryIndex, ScanHistoryIssueRecord,
    ScanHistoryPathRecord, ScanHistoryReportType, ScanHistorySummary, ScanIssueKind, ScanReport,
    ScanTargetReport, UtcTimestamp, Verdict,
};
use claw_ipc::*;
use std::path::PathBuf;

#[test]
fn serializes_history_and_quarantine_commands_with_stable_shapes() {
    let commands = vec![
        IpcCommand::ImportSignatureDatabase {
            path: PathBuf::from("/tmp/iocs.txt"),
        },
        IpcCommand::ValidateRules,
        IpcCommand::InspectYaraEngineCache,
        IpcCommand::RefreshYaraEngineCache,
        IpcCommand::Shutdown,
        IpcCommand::LoadAppConfig {
            path: Some(PathBuf::from("/tmp/claw.toml")),
        },
        IpcCommand::SaveAppConfig {
            path: PathBuf::from("/tmp/claw.toml"),
            config: AppConfig::default(),
        },
        IpcCommand::LoadPolicySettings {
            path: Some(PathBuf::from("/tmp/claw.toml")),
        },
        IpcCommand::SavePolicySettings {
            path: PathBuf::from("/tmp/claw.toml"),
            settings: IpcPolicySettings {
                allowlist_hashes: vec![String::from(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )],
                allowlist_paths: vec![PathBuf::from("/tmp/allowlisted.bin")],
                dry_run: true,
                quarantine_min_verdict: Verdict::Suspicious,
                alert_min_verdict: Verdict::LowRisk,
            },
        },
        IpcCommand::LoadHistoryIndex,
        IpcCommand::LoadHistoryEvent {
            scan_id: String::from("scan-1"),
        },
        IpcCommand::LoadHistoryHashEntry {
            sha256: String::from("hash-1"),
        },
        IpcCommand::ListSandboxTracesForScan {
            scan_id: String::from("scan-1"),
            limit: Some(5),
        },
        IpcCommand::ListSandboxTracesForHash {
            sha256: String::from("hash-1"),
            limit: 5,
        },
        IpcCommand::ListQuarantineEntries {
            limit: Some(7),
            status: Some(QuarantineEntryStatus::Active),
        },
        IpcCommand::ListQuarantineAuditEntries {
            artifact_id: Some(String::from("q-1")),
            limit: Some(25),
        },
        IpcCommand::LoadQuarantineEntry {
            artifact_id: String::from("q-1"),
        },
        IpcCommand::RestoreQuarantineEntry {
            artifact_id: String::from("q-1"),
            output: Some(PathBuf::from("/tmp/restored.bin")),
        },
        IpcCommand::ExportQuarantineEntry {
            artifact_id: String::from("q-1"),
            output: None,
        },
        IpcCommand::DeleteQuarantineEntry {
            artifact_id: String::from("q-1"),
        },
        IpcCommand::RescanQuarantineEntry {
            artifact_id: String::from("q-1"),
        },
    ];

    for (index, command) in commands.into_iter().enumerate() {
        let envelope = IpcCommandEnvelope::new(
            200 + u64::try_from(index).expect("command index fits in u64"),
            command.clone(),
        );
        let rendered = serde_json::to_value(&envelope).expect("json");
        assert_eq!(rendered["protocol_version"], 1);

        let decoded =
            IpcCommandEnvelope::from_json_line(&envelope.to_json_line().unwrap()).expect("decode");
        assert_eq!(decoded.command, command);
    }
}

#[test]
fn serializes_history_and_quarantine_events_with_stable_shapes() {
    let history_index = ScanHistoryIndex::default();
    let scan_id = String::from("scan-1");
    let sha256 = String::from("hash-1");
    let timestamp = UtcTimestamp::now();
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
    let event = ScanHistoryEvent {
        scan_id: scan_id.clone(),
        scanned_at: timestamp.clone(),
        target_path: PathBuf::from("/tmp/sample.bin"),
        recursive: false,
        report_type: ScanHistoryReportType::SingleFile,
        files: vec![ScanHistoryFileRecord {
            sha256: sha256.clone(),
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
    };
    let history_hash_entry = ScanHistoryHashEntry {
        sha256: sha256.clone(),
        first_seen: timestamp.clone(),
        last_seen: timestamp.clone(),
        observation_count: 2,
        latest_verdict: Verdict::Clean,
        latest_score: 0,
        latest_size: 123,
        latest_detector_ids: vec![],
        latest_finding_ids: vec![],
        last_scan_id: scan_id.clone(),
        path_history: vec![ScanHistoryPathRecord {
            path: PathBuf::from("/tmp/sample.bin"),
            is_virtual: false,
            first_seen: timestamp.clone(),
            last_seen: timestamp.clone(),
            observations: 2,
        }],
    };
    let quarantine_entry = QuarantineEntry {
        artifact_id: String::from("q-1"),
        status: QuarantineEntryStatus::Active,
        original_path: PathBuf::from("/tmp/sample.bin"),
        original_name: String::from("sample.bin"),
        original_extension: Some(String::from("bin")),
        original_size: 123,
        quarantined_path: PathBuf::from("/var/lib/claw/q-1.bin"),
        sha256: sha256.clone(),
        stored_at: timestamp.clone(),
        restored_at: None,
        deleted_at: None,
        total_score: 12,
        verdict: Verdict::Suspicious,
        detector_snapshot: QuarantineDetectorSnapshot {
            finding_count: 1,
            detector_ids: vec![String::from("pe.suspicious_imports")],
            finding_ids: vec![String::from("finding-1")],
        },
        last_rescan: Some(QuarantineRescanSnapshot {
            rescanned_at: timestamp.clone(),
            verdict: Verdict::LowRisk,
            total_score: 3,
            detector_ids: vec![],
            finding_ids: vec![],
        }),
        findings: vec![],
    };
    let scan_report = ScanReport::from_parts(
        FileContext {
            name: String::from("sample.bin"),
            path: PathBuf::from("/tmp/sample.bin"),
            extension: Some(String::from("bin")),
            size: 123,
        },
        sha256.clone(),
        Vec::new(),
    );
    let quarantine_export = QuarantineExportResult {
        artifact_id: String::from("q-1"),
        export_directory: PathBuf::from("/tmp/export"),
        artifact_path: PathBuf::from("/tmp/export/q-1.bin"),
        manifest_path: PathBuf::from("/tmp/export/q-1.json"),
    };
    let quarantine_audit = QuarantineAuditEntry {
        cursor_id: Some(99),
        artifact_id: String::from("q-1"),
        action: QuarantineAuditAction::Exported,
        observed_at: timestamp.clone(),
        detail: Some(String::from(
            "export_directory=/tmp/export artifact_path=/tmp/export/q-1.bin manifest_path=/tmp/export/q-1.json",
        )),
    };
    let sandbox_trace = IpcSandboxTraceRecord {
        scan_id: scan_id.clone(),
        sha256: sha256.clone(),
        recorded_at: timestamp.clone(),
        trace: IpcSandboxTrace {
            events: vec![IpcSandboxTraceEvent {
                timestamp_ms: String::from("1"),
                kind: SandboxEventKind::ApiCall,
                target: String::from("CreateFileW"),
                arguments: Default::default(),
            }],
            event_limit: 64,
            dropped_event_count: 0,
            stop_reason: IpcSandboxStopReason::Completed,
            elapsed_ms: String::from("10"),
        },
    };

    let events = vec![
        IpcEvent::SignatureDatabaseImported {
            result: signature_import_result.clone(),
        },
        IpcEvent::ShutdownRequested,
        IpcEvent::RulesValidated {
            report: rules_report.clone(),
        },
        IpcEvent::YaraEngineCacheInspected {
            status: Some(yara_cache_status.clone()),
        },
        IpcEvent::YaraEngineCacheRefreshed {
            status: Some(yara_cache_status),
        },
        IpcEvent::HistoryIndex {
            index: history_index,
        },
        IpcEvent::AppConfigLoaded {
            path: Some(PathBuf::from("/tmp/claw.toml")),
            config: AppConfig::default(),
        },
        IpcEvent::AppConfigSaved {
            path: PathBuf::from("/tmp/claw.toml"),
        },
        IpcEvent::PolicySettingsLoaded {
            path: Some(PathBuf::from("/tmp/claw.toml")),
            settings: IpcPolicySettings {
                allowlist_hashes: vec![String::from(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )],
                allowlist_paths: vec![PathBuf::from("/tmp/allowlisted.bin")],
                dry_run: true,
                quarantine_min_verdict: Verdict::Suspicious,
                alert_min_verdict: Verdict::LowRisk,
            },
        },
        IpcEvent::PolicySettingsSaved {
            path: PathBuf::from("/tmp/claw.toml"),
        },
        IpcEvent::HistoryEvent {
            scan_id: scan_id.clone(),
            event: Some(event),
        },
        IpcEvent::HistoryHashEntry {
            sha256: sha256.clone(),
            entry: Some(history_hash_entry),
        },
        IpcEvent::SandboxTracesForScan {
            scan_id: scan_id.clone(),
            traces: vec![sandbox_trace.clone()],
        },
        IpcEvent::SandboxTracesForHash {
            sha256: sha256.clone(),
            traces: vec![sandbox_trace],
        },
        IpcEvent::QuarantineEntries {
            entries: vec![quarantine_entry.clone()],
        },
        IpcEvent::QuarantineAuditEntries {
            artifact_id: Some(String::from("q-1")),
            entries: vec![quarantine_audit],
        },
        IpcEvent::QuarantineLoaded {
            artifact_id: String::from("q-1"),
            entry: Some(quarantine_entry.clone()),
        },
        IpcEvent::QuarantineRestored {
            artifact_id: String::from("q-1"),
            path: PathBuf::from("/tmp/restored.bin"),
        },
        IpcEvent::QuarantineExported {
            artifact_id: String::from("q-1"),
            result: quarantine_export,
        },
        IpcEvent::QuarantineDeleted {
            artifact_id: String::from("q-1"),
            entry: quarantine_entry,
        },
        IpcEvent::QuarantineRescanned {
            artifact_id: String::from("q-1"),
            report: ScanTargetReport::SingleFile(scan_report),
        },
        IpcEvent::SandboxTracesForScan {
            scan_id,
            traces: vec![],
        },
    ];

    for event in events {
        let envelope = IpcEventEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            command_id: 42,
            kind: IpcEventKind::Completed {
                event: event.clone(),
            },
        };

        let rendered = serde_json::to_value(&envelope).expect("json");
        assert_eq!(rendered["protocol_version"], 1);

        let decoded =
            IpcEventEnvelope::from_json_line(&envelope.to_json_line().unwrap()).expect("decode");
        assert_eq!(decoded.protocol_version, IPC_PROTOCOL_VERSION);
        match decoded.kind {
            IpcEventKind::Completed {
                event: decoded_event,
            } => {
                assert_eq!(decoded_event, event);
            }
            other => panic!("expected completed event, got {other:?}"),
        }
    }
}
