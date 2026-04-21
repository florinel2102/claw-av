// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api::{AppConfig, save_app_config};
use claw_daemon::runtime::ipc::{
    IPC_PROTOCOL_VERSION, IpcCommand, IpcCommandEnvelope, IpcEvent, IpcEventEnvelope, IpcEventKind,
    IpcJobResult, IpcJobSource, IpcJobStatus, IpcPolicySettings, IpcScanRequest,
};
use std::fs;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::tempdir;

#[test]
fn daemon_binary_processes_stdio_ipc_commands() {
    let temp_dir = tempdir().expect("tempdir");
    let (config_path, daemon_config) = write_isolated_daemon_config(&temp_dir);
    let sample_path = fixture_path("safe/hello.txt");
    let query = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 1,
        command: IpcCommand::QueryPendingLen,
    };
    let submit = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 2,
        command: IpcCommand::Submit {
            request: IpcScanRequest::File { path: sample_path },
            source: IpcJobSource::Cli,
            config: daemon_config.clone(),
            ioc_path: None,
        },
    };
    let run = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 3,
        command: IpcCommand::RunUntilIdle,
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_claw-daemon"))
        .arg("--config")
        .arg(&config_path)
        .current_dir(workspace_root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        stdin
            .write_all(
                format!(
                    "{}{}{}",
                    query.to_json_line().expect("encode query"),
                    submit.to_json_line().expect("encode submit"),
                    run.to_json_line().expect("encode run"),
                )
                .as_bytes(),
            )
            .expect("write daemon commands");
    }

    let output = child.wait_with_output().expect("wait for daemon");
    assert!(
        output.status.success(),
        "daemon stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses: Vec<IpcEventEnvelope> = String::from_utf8(output.stdout)
        .expect("daemon stdout utf8")
        .lines()
        .map(IpcEventEnvelope::from_json_line)
        .collect::<Result<Vec<_>, _>>()
        .expect("decode daemon responses");

    assert_eq!(responses.len(), 3);

    match &responses[0].kind {
        IpcEventKind::Completed {
            event: IpcEvent::PendingLen { pending },
        } => {
            assert_eq!(responses[0].command_id, 1);
            assert_eq!(*pending, 0);
        }
        other => panic!("expected pending response, got {other:?}"),
    }

    match &responses[1].kind {
        IpcEventKind::Completed {
            event: IpcEvent::Submitted { job_id },
        } => {
            assert_eq!(responses[1].command_id, 2);
            assert_eq!(*job_id, 1);
        }
        other => panic!("expected submitted response, got {other:?}"),
    }

    match &responses[2].kind {
        IpcEventKind::Completed {
            event: IpcEvent::RunComplete { records },
        } => {
            assert_eq!(responses[2].command_id, 3);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id, 1);
        }
        other => panic!("expected run response, got {other:?}"),
    }
}

#[test]
fn daemon_binary_serializes_weighted_decision_in_query_result() {
    let temp_dir = tempdir().expect("tempdir");
    let (config_path, mut daemon_config) = write_isolated_daemon_config(&temp_dir);
    let sample_path = fixture_path("safe/hello.txt");
    daemon_config.decision.engine_weights.signature = 1.25;

    let submit = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 1,
        command: IpcCommand::Submit {
            request: IpcScanRequest::File { path: sample_path },
            source: IpcJobSource::Cli,
            config: daemon_config,
            ioc_path: None,
        },
    };
    let run = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 2,
        command: IpcCommand::RunUntilIdle,
    };
    let query_result = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 3,
        command: IpcCommand::QueryResult { job_id: 1 },
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_claw-daemon"))
        .arg("--config")
        .arg(&config_path)
        .current_dir(workspace_root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        stdin
            .write_all(
                format!(
                    "{}{}{}",
                    submit.to_json_line().expect("encode submit"),
                    run.to_json_line().expect("encode run"),
                    query_result.to_json_line().expect("encode query result"),
                )
                .as_bytes(),
            )
            .expect("write daemon commands");
    }

    let output = child.wait_with_output().expect("wait for daemon");
    assert!(
        output.status.success(),
        "daemon stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses: Vec<IpcEventEnvelope> = String::from_utf8(output.stdout)
        .expect("daemon stdout utf8")
        .lines()
        .map(IpcEventEnvelope::from_json_line)
        .collect::<Result<Vec<_>, _>>()
        .expect("decode daemon responses");

    assert_eq!(responses.len(), 3);
    let rendered = serde_json::to_value(&responses[2]).expect("json");

    match &responses[0].kind {
        IpcEventKind::Completed {
            event: IpcEvent::Submitted { job_id },
        } => {
            assert_eq!(responses[0].command_id, 1);
            assert_eq!(*job_id, 1);
        }
        other => panic!("expected submitted response, got {other:?}"),
    }

    match &responses[1].kind {
        IpcEventKind::Completed {
            event: IpcEvent::RunComplete { records },
        } => {
            assert_eq!(responses[1].command_id, 2);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].job_id, 1);
            assert_eq!(records[0].status, IpcJobStatus::Finished);
        }
        other => panic!("expected run response, got {other:?}"),
    }

    match &responses[2].kind {
        IpcEventKind::Completed {
            event: IpcEvent::Result { job_id, result },
        } => {
            assert_eq!(responses[2].command_id, 3);
            assert_eq!(*job_id, 1);

            let result = result.as_ref().expect("result payload should exist");
            match result {
                IpcJobResult::File(report) => {
                    assert_eq!(report.total_score, 0);
                    assert_eq!(report.file.name, "hello.txt");
                }
                other => panic!("expected file result, got {other:?}"),
            }
            assert_eq!(rendered["kind"]["event"]["result"]["result_type"], "file");
            assert_eq!(
                rendered["kind"]["event"]["result"]["result"]["verdict"],
                "clean"
            );
            assert_eq!(
                rendered["kind"]["event"]["result"]["result"]["weighted_decision"]["weighted_score"],
                0
            );
            assert_eq!(
                rendered["kind"]["event"]["result"]["result"]["weighted_decision"]["weighted_verdict"],
                "clean"
            );
        }
        other => panic!("expected result response, got {other:?}"),
    }
}

#[test]
fn daemon_binary_processes_history_and_quarantine_queries() {
    let temp_dir = tempdir().expect("tempdir");
    let (config_path, _daemon_config) = write_isolated_daemon_config(&temp_dir);
    let policy_path = temp_dir.path().join("policy.toml");
    let load_history_index = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 1,
        command: IpcCommand::LoadHistoryIndex,
    };
    let load_history_event = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 2,
        command: IpcCommand::LoadHistoryEvent {
            scan_id: String::from("missing-scan"),
        },
    };
    let load_history_hash_entry = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 3,
        command: IpcCommand::LoadHistoryHashEntry {
            sha256: String::from("missing-hash"),
        },
    };
    let list_sandbox_traces = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 4,
        command: IpcCommand::ListSandboxTracesForScan {
            scan_id: String::from("missing-scan"),
            limit: Some(10),
        },
    };
    let list_quarantine_entries = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 5,
        command: IpcCommand::ListQuarantineEntries {
            limit: Some(10),
            status: None,
        },
    };
    let list_quarantine_audit_entries = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 6,
        command: IpcCommand::ListQuarantineAuditEntries {
            artifact_id: Some(String::from("q-001")),
            limit: Some(10),
        },
    };
    let save_config = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 7,
        command: IpcCommand::SaveAppConfig {
            path: config_path.clone(),
            config: AppConfig::default(),
        },
    };
    let load_config = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 8,
        command: IpcCommand::LoadAppConfig {
            path: Some(config_path.clone()),
        },
    };
    let save_policy = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 9,
        command: IpcCommand::SavePolicySettings {
            path: policy_path.clone(),
            settings: IpcPolicySettings {
                allowlist_hashes: vec![String::from(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )],
                allowlist_paths: vec![PathBuf::from("/tmp/allowlisted.bin")],
                dry_run: true,
                quarantine_min_verdict: claw_scanner::domain::Verdict::Suspicious,
                alert_min_verdict: claw_scanner::domain::Verdict::LowRisk,
            },
        },
    };
    let load_policy = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 10,
        command: IpcCommand::LoadPolicySettings {
            path: Some(policy_path.clone()),
        },
    };
    let load_dashboard_summary = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 11,
        command: IpcCommand::LoadDashboardSummary {
            window_days: Some(7),
        },
    };
    let search_history = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 12,
        command: IpcCommand::SearchHistory {
            query: claw_scanner::domain::ScanHistorySearchQuery {
                path: Some(PathBuf::from("/tmp/archive.zip::b.bin")),
                sha256: Some(String::from("threshold")),
                verdict: Some(claw_scanner::domain::Verdict::LowRisk),
                scanned_from: None,
                scanned_to: None,
                limit: 5,
            },
        },
    };
    let load_finding_drill_down = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 13,
        command: IpcCommand::LoadFindingDrillDown {
            scan_id: String::from("missing-scan"),
            file_path: PathBuf::from("/tmp/missing.bin"),
            finding_id: String::from("missing-finding"),
        },
    };
    let load_bootstrap_state = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 14,
        command: IpcCommand::LoadBootstrapState,
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_claw-daemon"))
        .arg("--config")
        .arg(&config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        stdin
            .write_all(
                format!(
                    "{}{}{}{}{}{}{}{}{}{}{}{}{}{}",
                    load_history_index
                        .to_json_line()
                        .expect("encode history index"),
                    load_history_event
                        .to_json_line()
                        .expect("encode history event"),
                    load_history_hash_entry
                        .to_json_line()
                        .expect("encode history hash entry"),
                    list_sandbox_traces
                        .to_json_line()
                        .expect("encode sandbox traces"),
                    list_quarantine_entries
                        .to_json_line()
                        .expect("encode quarantine list"),
                    list_quarantine_audit_entries
                        .to_json_line()
                        .expect("encode quarantine audit list"),
                    save_config.to_json_line().expect("encode save config"),
                    load_config.to_json_line().expect("encode load config"),
                    save_policy.to_json_line().expect("encode save policy"),
                    load_policy.to_json_line().expect("encode load policy"),
                    load_dashboard_summary
                        .to_json_line()
                        .expect("encode load dashboard summary"),
                    search_history
                        .to_json_line()
                        .expect("encode search history"),
                    load_finding_drill_down
                        .to_json_line()
                        .expect("encode load finding drill-down"),
                    load_bootstrap_state
                        .to_json_line()
                        .expect("encode load bootstrap state"),
                )
                .as_bytes(),
            )
            .expect("write daemon commands");
    }

    let output = child.wait_with_output().expect("wait for daemon");
    assert!(
        output.status.success(),
        "daemon stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses: Vec<IpcEventEnvelope> = String::from_utf8(output.stdout)
        .expect("daemon stdout utf8")
        .lines()
        .map(IpcEventEnvelope::from_json_line)
        .collect::<Result<Vec<_>, _>>()
        .expect("decode daemon responses");

    assert_eq!(responses.len(), 14);

    match &responses[0].kind {
        IpcEventKind::Completed {
            event: IpcEvent::HistoryIndex { index },
        } => {
            assert_eq!(responses[0].command_id, 1);
            assert_eq!(index.version, 1);
        }
        other => panic!("expected history index response, got {other:?}"),
    }

    match &responses[1].kind {
        IpcEventKind::Completed {
            event: IpcEvent::HistoryEvent { scan_id, event },
        } => {
            assert_eq!(responses[1].command_id, 2);
            assert_eq!(scan_id, "missing-scan");
            assert!(event.is_none());
        }
        other => panic!("expected history event response, got {other:?}"),
    }

    match &responses[2].kind {
        IpcEventKind::Completed {
            event: IpcEvent::HistoryHashEntry { sha256, entry },
        } => {
            assert_eq!(responses[2].command_id, 3);
            assert_eq!(sha256, "missing-hash");
            assert!(entry.is_none());
        }
        other => panic!("expected history hash entry response, got {other:?}"),
    }

    match &responses[3].kind {
        IpcEventKind::Completed {
            event: IpcEvent::SandboxTracesForScan { scan_id, traces },
        } => {
            assert_eq!(responses[3].command_id, 4);
            assert_eq!(scan_id, "missing-scan");
            assert!(traces.is_empty());
        }
        other => panic!("expected sandbox traces response, got {other:?}"),
    }

    match &responses[4].kind {
        IpcEventKind::Completed {
            event: IpcEvent::QuarantineEntries { entries },
        } => {
            assert_eq!(responses[4].command_id, 5);
            assert!(entries.is_empty());
        }
        other => panic!("expected quarantine list response, got {other:?}"),
    }

    match &responses[5].kind {
        IpcEventKind::Completed {
            event:
                IpcEvent::QuarantineAuditEntries {
                    artifact_id,
                    entries,
                },
        } => {
            assert_eq!(responses[5].command_id, 6);
            assert_eq!(artifact_id.as_deref(), Some("q-001"));
            assert!(entries.is_empty());
        }
        other => panic!("expected quarantine audit list response, got {other:?}"),
    }

    match &responses[6].kind {
        IpcEventKind::Completed {
            event: IpcEvent::AppConfigSaved { path },
        } => {
            assert_eq!(responses[6].command_id, 7);
            assert_eq!(path, &config_path);
            assert!(config_path.exists(), "config file should be written");
        }
        other => panic!("expected config saved response, got {other:?}"),
    }

    match &responses[7].kind {
        IpcEventKind::Completed {
            event: IpcEvent::AppConfigLoaded { path, config },
        } => {
            assert_eq!(responses[7].command_id, 8);
            assert_eq!(path.as_ref(), Some(&config_path));
            assert_eq!(config, &AppConfig::default());
        }
        other => panic!("expected config loaded response, got {other:?}"),
    }

    match &responses[8].kind {
        IpcEventKind::Completed {
            event: IpcEvent::PolicySettingsSaved { path },
        } => {
            assert_eq!(responses[8].command_id, 9);
            assert_eq!(path, &policy_path);
            assert!(policy_path.exists(), "policy file should be written");
        }
        other => panic!("expected policy saved response, got {other:?}"),
    }

    match &responses[9].kind {
        IpcEventKind::Completed {
            event: IpcEvent::PolicySettingsLoaded { path, settings },
        } => {
            assert_eq!(responses[9].command_id, 10);
            assert_eq!(path.as_ref(), Some(&policy_path));
            assert!(settings.dry_run);
        }
        other => panic!("expected policy loaded response, got {other:?}"),
    }

    match &responses[10].kind {
        IpcEventKind::Completed {
            event: IpcEvent::DashboardSummary { summary },
        } => {
            assert_eq!(responses[10].command_id, 11);
            assert_eq!(summary.window_days, 7);
            assert!(summary.today.scan_count <= summary.today.file_count);
            assert!(summary.findings_by_family.len() <= 8);
            assert_eq!(summary.verdict_trend.len(), 7);
        }
        other => panic!("expected dashboard summary response, got {other:?}"),
    }

    match &responses[11].kind {
        IpcEventKind::Completed {
            event: IpcEvent::HistorySearchResults { events },
        } => {
            assert_eq!(responses[11].command_id, 12);
            assert!(events.is_empty());
        }
        other => panic!("expected history search response, got {other:?}"),
    }

    match &responses[12].kind {
        IpcEventKind::Failed { message } => {
            assert_eq!(responses[12].command_id, 13);
            assert!(message.contains("finding drill-down not found"));
        }
        other => panic!("expected failed drill-down response, got {other:?}"),
    }

    match &responses[13].kind {
        IpcEventKind::Completed {
            event: IpcEvent::BootstrapState { state },
        } => {
            assert_eq!(responses[13].command_id, 14);
            assert_eq!(state.capabilities.len(), 8);
            assert_eq!(state.runtime_health.pending_jobs, 0);
            assert_eq!(state.dashboard_summary.window_days, 7);
            assert_eq!(state.history_index.version, 1);
            assert!(state.recent_jobs.iter().all(|job| job.job_id > 0));
            assert_eq!(state.quarantine_counts.total, 0);
        }
        other => panic!("expected bootstrap snapshot response, got {other:?}"),
    }
}

#[test]
fn daemon_binary_processes_rules_validation_query() {
    let temp_dir = tempdir().expect("temporary directory");
    let config_path = temp_dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            "[rules]\npath = \"{}\"\n",
            workspace_root().join("rules").display()
        ),
    )
    .expect("write config");

    let validate_rules = IpcCommandEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        id: 1,
        command: IpcCommand::ValidateRules,
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_claw-daemon"))
        .arg("--config")
        .arg(&config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        stdin
            .write_all(
                validate_rules
                    .to_json_line()
                    .expect("encode validate")
                    .as_bytes(),
            )
            .expect("write daemon commands");
    }

    let output = child.wait_with_output().expect("wait for daemon");
    assert!(
        output.status.success(),
        "daemon stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses: Vec<IpcEventEnvelope> = String::from_utf8(output.stdout)
        .expect("daemon stdout utf8")
        .lines()
        .map(IpcEventEnvelope::from_json_line)
        .collect::<Result<Vec<_>, _>>()
        .expect("decode daemon responses");

    assert_eq!(responses.len(), 1);
    match &responses[0].kind {
        IpcEventKind::Completed {
            event: IpcEvent::RulesValidated { report },
        } => {
            assert_eq!(responses[0].command_id, 1);
            assert!(report.files_checked > 0);
            assert!(!report.root_path.is_empty());
        }
        other => panic!("expected rules validation response, got {other:?}"),
    }
}

fn fixture_path(relative: &str) -> PathBuf {
    workspace_root().join("tests/fixtures").join(relative)
}

fn write_isolated_daemon_config(temp_dir: &tempfile::TempDir) -> (PathBuf, AppConfig) {
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");
    config.daemon.runtime_dir = temp_dir.path().join("run");
    config.yara.enabled = false;

    fs::create_dir_all(&config.history.path).expect("create history dir");
    fs::create_dir_all(&config.quarantine.path).expect("create quarantine dir");
    fs::create_dir_all(&config.daemon.runtime_dir).expect("create runtime dir");

    let config_path = temp_dir.path().join("claw.toml");
    save_app_config(&config_path, &config).expect("write daemon config");

    (config_path, config)
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}
