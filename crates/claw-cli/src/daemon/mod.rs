// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{cli, scan::daemon_client::BlockingDaemonClient};
use claw_app::{api, ClawError};
use claw_daemon::runtime::ipc::{
    IpcCommand, IpcEvent, IpcEventKind, IpcJobEventKind, IpcYaraRuntimeState,
};
use serde::Serialize;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DaemonStatusCode {
    Ready,
    Busy,
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DaemonStatusReport {
    endpoint: String,
    status_code: DaemonStatusCode,
    pending_jobs: usize,
    max_queue_depth: usize,
    remaining_capacity: usize,
    yara_status: claw_daemon::runtime::ipc::IpcYaraRuntimeStatus,
}

pub(crate) fn start(
    config: &api::AppConfig,
    daemon_bin: Option<&Path>,
) -> claw_app::Result<String> {
    if BlockingDaemonClient::connect(config).is_ok() {
        return Ok(format!(
            "Claw daemon is already running at {}",
            claw_daemon::transport::endpoint(config).display()
        ));
    }

    fs::create_dir_all(&config.daemon.runtime_dir).map_err(|source| ClawError::Io {
        path: config.daemon.runtime_dir.clone(),
        source,
    })?;

    let daemon_config_path = config.daemon.runtime_dir.join("daemon.toml");
    let daemon_config = toml::to_string(config).map_err(|source| ClawError::ConfigParse {
        path: daemon_config_path.clone(),
        message: source.to_string(),
    })?;

    fs::write(&daemon_config_path, daemon_config).map_err(|source| ClawError::Io {
        path: daemon_config_path.clone(),
        source,
    })?;

    let current_dir = std::env::current_dir().map_err(|source| ClawError::Io {
        path: PathBuf::from("."),
        source,
    })?;
    let daemon_bin = daemon_binary_path(daemon_bin, &current_dir)?;

    Command::new(&daemon_bin)
        .arg("serve")
        .arg("--config")
        .arg(&daemon_config_path)
        .current_dir(current_dir)
        //Throw away daemon output
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| ClawError::Io {
            path: daemon_bin.clone(),
            source,
        })?;

    for _ in 0..100 {
        if BlockingDaemonClient::connect(config).is_ok() {
            return Ok(format!(
                "Claw daemon started at {}",
                claw_daemon::transport::endpoint(config).display()
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }

    Err(io_error(
        config,
        "daemon did not become ready after startup",
    ))
}

fn status_report(config: &api::AppConfig) -> claw_app::Result<DaemonStatusReport> {
    let mut client = BlockingDaemonClient::connect(config)?;
    let capacity_event = client.request(IpcCommand::QueryCapacity)?;
    let yara_event = client.request(IpcCommand::QueryYaraStatus)?;

    let (pending, max_depth, remaining) = match capacity_event.kind {
        IpcEventKind::Completed {
            event:
                IpcEvent::Capacity {
                    pending,
                    max_depth,
                    remaining,
                },
        } => Ok((pending, max_depth, remaining)),
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon status response: {other:?}"),
        )),
    }?;

    let yara_status = match yara_event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::YaraStatus { status },
        } => Ok(status),
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon YARA status response: {other:?}"),
        )),
    }?;

    Ok(DaemonStatusReport {
        endpoint: claw_daemon::transport::endpoint(config)
            .display()
            .to_string(),
        status_code: classify_status(pending, &yara_status),
        pending_jobs: pending,
        max_queue_depth: max_depth,
        remaining_capacity: remaining,
        yara_status,
    })
}

fn health_report(config: &api::AppConfig) -> claw_app::Result<DaemonStatusReport> {
    let mut client = BlockingDaemonClient::connect(config)?;
    let health_event = client.request(IpcCommand::QueryRuntimeHealth)?;

    let health = match health_event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::RuntimeHealth { health },
        } => Ok(health),
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon health response: {other:?}"),
        )),
    }?;

    Ok(DaemonStatusReport {
        endpoint: claw_daemon::transport::endpoint(config)
            .display()
            .to_string(),
        status_code: classify_status(health.pending_jobs, &health.yara_status),
        pending_jobs: health.pending_jobs,
        max_queue_depth: health.max_queue_depth,
        remaining_capacity: health.remaining_capacity,
        yara_status: health.yara_status,
    })
}

pub(crate) fn status(config: &api::AppConfig) -> claw_app::Result<String> {
    let report = status_report(config)?;
    Ok(render_daemon_report("Claw Daemon Status", &report))
}

pub(crate) fn status_json(config: &api::AppConfig) -> claw_app::Result<String> {
    let report = status_report(config)?;
    serde_json::to_string_pretty(&report).map_err(ClawError::Json)
}

pub(crate) fn health(config: &api::AppConfig) -> claw_app::Result<String> {
    let report = health_report(config)?;
    Ok(render_daemon_report("Claw Daemon Health", &report))
}

pub(crate) fn health_json(config: &api::AppConfig) -> claw_app::Result<String> {
    let report = health_report(config)?;
    serde_json::to_string_pretty(&report).map_err(ClawError::Json)
}

pub(crate) fn stop(config: &api::AppConfig) -> claw_app::Result<String> {
    let mut client = match BlockingDaemonClient::connect(config) {
        Ok(client) => client,
        Err(_) => {
            return Ok(format!(
                "Claw daemon is not running at {}",
                claw_daemon::transport::endpoint(config).display()
            ));
        }
    };

    let event = client.request(IpcCommand::Shutdown)?;
    match event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::ShutdownRequested,
        } => {}
        IpcEventKind::Failed { message } => return Err(io_error(config, message)),
        other => {
            return Err(io_error(
                config,
                format!("unexpected daemon stop response: {other:?}"),
            ));
        }
    }

    for _ in 0..40 {
        if BlockingDaemonClient::connect(config).is_err() {
            return Ok(format!(
                "Claw daemon stopped at {}",
                claw_daemon::transport::endpoint(config).display()
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }

    Err(io_error(
        config,
        "daemon did not shut down after stop request",
    ))
}

pub(crate) fn restart(
    config: &api::AppConfig,
    daemon_bin: Option<&Path>,
) -> claw_app::Result<String> {
    let _ = stop(config)?;
    let _ = start(config, daemon_bin)?;
    Ok(format!(
        "Claw daemon restarted at {}",
        claw_daemon::transport::endpoint(config).display()
    ))
}

pub(crate) fn reload(config: &api::AppConfig) -> claw_app::Result<String> {
    let mut client = BlockingDaemonClient::connect(config)?;
    let event = client.request(IpcCommand::ReloadConfig {
        config: config.clone(),
    })?;

    match event.kind {
        IpcEventKind::Completed {
            event:
                IpcEvent::ConfigReloaded {
                    max_queue_depth,
                    recent_jobs_limit,
                    yara_status,
                },
        } => Ok(format!(
            "Claw daemon config reloaded\n===========================\nEndpoint:          {}\nMax queue depth:   {}\nRecent jobs limit: {}\nYARA:              {}{}\n",
            claw_daemon::transport::endpoint(config).display(),
            max_queue_depth,
            recent_jobs_limit,
            format_yara_state(&yara_status.state),
            yara_status
                .last_error
                .as_ref()
                .map(|error| format!(" ({error})"))
                .unwrap_or_default(),
        ).trim_end().to_owned()),
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon reload response: {other:?}"),
        )),
    }
}

pub(crate) fn jobs(
    config: &api::AppConfig,
    limit: Option<usize>,
    before_id: Option<u64>,
) -> claw_app::Result<String> {
    let mut client = BlockingDaemonClient::connect(config)?;
    let event = client.request(IpcCommand::ListRecent { limit, before_id })?;

    match event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::RecentJobs { jobs },
        } => {
            let mut output = String::from("Claw Daemon Jobs\n================\n");
            output.push_str(&format!(
                "Endpoint: {}\n",
                claw_daemon::transport::endpoint(config).display()
            ));

            if jobs.is_empty() {
                output.push_str("Recent jobs: none");
                return Ok(output);
            }

            output.push_str("Recent jobs:\n");
            for job in jobs {
                let cursor_id = job
                    .cursor_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| String::from("-"));
                output.push_str(&format!(
                    "  - id={} [{} | {:?}] {:?}\n",
                    cursor_id,
                    format_job_status(&job.status),
                    job.source,
                    job.request
                ));
            }
            Ok(output.trim_end().to_owned())
        }
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon jobs response: {other:?}"),
        )),
    }
}

pub(crate) fn events(
    config: &api::AppConfig,
    limit: usize,
    before_id: Option<u64>,
) -> claw_app::Result<String> {
    let mut client = BlockingDaemonClient::connect(config)?;
    let event = client.request(IpcCommand::ListEvents { limit, before_id })?;

    match event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::RecentEvents { events },
        } => {
            let mut output = String::from("Claw Daemon Events\n==================\n");
            output.push_str(&format!(
                "Endpoint: {}\n",
                claw_daemon::transport::endpoint(config).display()
            ));

            if events.is_empty() {
                output.push_str("Recent events: none");
                return Ok(output);
            }

            output.push_str("Recent events:\n");
            for event in events {
                let cursor_id = event
                    .cursor_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| String::from("-"));
                let source = event
                    .source
                    .map(|source| format!("{source:?}"))
                    .unwrap_or_else(|| String::from("-"));
                let request = event
                    .request
                    .map(|request| format!("{request:?}"))
                    .unwrap_or_else(|| String::from("-"));
                let job_id = event
                    .job_id
                    .map(|job_id| job_id.to_string())
                    .unwrap_or_else(|| String::from("-"));
                let detail = event
                    .detail
                    .as_ref()
                    .map(|detail| format!(" | {detail}"))
                    .unwrap_or_default();
                output.push_str(&format!(
                    "  - id={} {} [{}] job={} source={} request={}{}\n",
                    cursor_id,
                    event.observed_at,
                    format_event_kind(event.kind),
                    job_id,
                    source,
                    request,
                    detail
                ));
            }
            Ok(output.trim_end().to_owned())
        }
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon events response: {other:?}"),
        )),
    }
}

pub(crate) fn execute(
    args: &cli::DaemonArgs,
    config: &api::AppConfig,
    daemon_bin: Option<&Path>,
) -> claw_app::Result<String> {
    match &args.command {
        cli::DaemonCommands::Start => start(config, daemon_bin),
        cli::DaemonCommands::Reload => reload(config),
        cli::DaemonCommands::Status(args) => {
            if args.json {
                status_json(config)
            } else {
                status(config)
            }
        }
        cli::DaemonCommands::Health(args) => {
            if args.json {
                health_json(config)
            } else {
                health(config)
            }
        }
        cli::DaemonCommands::Stop => stop(config),
        cli::DaemonCommands::Restart => restart(config, daemon_bin),
        cli::DaemonCommands::Jobs(args) => jobs(config, args.limit, args.before_id),
        cli::DaemonCommands::Events(args) => events(config, args.limit, args.before_id),
    }
}

fn daemon_binary_path(
    override_path: Option<&Path>,
    current_dir: &Path,
) -> claw_app::Result<PathBuf> {
    if let Some(path) = override_path {
        return Ok(path.to_path_buf());
    }

    if let Some(path) = local_daemon_binary_path() {
        return Ok(path);
    }

    let workspace_root = workspace_root_from_current_exe().ok_or_else(|| ClawError::Io {
        path: current_dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::NotFound,
            "could not locate the built claw-daemon binary and no Cargo workspace root was found",
        ),
    })?;

    build_daemon_binary(&workspace_root)?;

    local_daemon_binary_path().ok_or_else(|| ClawError::Io {
        path: workspace_root
            .join("target")
            .join("debug")
            .join(binary_name("claw-daemon")),
        source: io::Error::new(
            io::ErrorKind::NotFound,
            "claw-daemon binary was not produced after building the workspace package",
        ),
    })
}

fn build_daemon_binary(workspace_root: &Path) -> claw_app::Result<()> {
    let output = Command::new("cargo")
        .current_dir(workspace_root)
        .args(["build", "-p", "claw-daemon", "--quiet"])
        .output()
        .map_err(|source| ClawError::Io {
            path: workspace_root.to_path_buf(),
            source,
        })?;

    if output.status.success() {
        return Ok(());
    }

    let message = format!(
        "failed to build claw-daemon binary\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    Err(ClawError::Io {
        path: workspace_root.to_path_buf(),
        source: io::Error::other(message),
    })
}

fn workspace_root_from_current_exe() -> Option<PathBuf> {
    let current_exe = env::current_exe().ok()?;
    for ancestor in current_exe.ancestors().skip(1) {
        if ancestor.join("Cargo.toml").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }

    None
}

fn local_daemon_binary_path() -> Option<PathBuf> {
    let workspace_root = workspace_root_from_current_exe()?;
    let binary_path = workspace_root
        .join("target")
        .join("debug")
        .join(binary_name("claw-daemon"));

    binary_path.is_file().then_some(binary_path)
}

fn binary_name(name: &str) -> String {
    format!("{name}{}", env::consts::EXE_SUFFIX)
}

fn io_error(config: &api::AppConfig, message: impl Into<String>) -> ClawError {
    ClawError::Io {
        path: claw_daemon::transport::endpoint_io_path(config),
        source: io::Error::other(message.into()),
    }
}

fn format_job_status(status: &claw_daemon::runtime::ipc::IpcJobStatus) -> &'static str {
    match status {
        claw_daemon::runtime::ipc::IpcJobStatus::Queued => "queued",
        claw_daemon::runtime::ipc::IpcJobStatus::Running => "running",
        claw_daemon::runtime::ipc::IpcJobStatus::Finished => "finished",
        claw_daemon::runtime::ipc::IpcJobStatus::Failed => "failed",
        claw_daemon::runtime::ipc::IpcJobStatus::Cancelled => "cancelled",
    }
}

fn render_daemon_report(title: &str, report: &DaemonStatusReport) -> String {
    format!(
        "{title}\n===================\nEndpoint:  {}\nStatus:    {}\nPending:   {}\nRemaining: {}\nCapacity:  {}\nYARA:      {}{}\nRules:     {}\nCompiled:  {}\nTracked:   {}\n",
        report.endpoint,
        format_status_code(report.status_code),
        report.pending_jobs,
        report.remaining_capacity,
        report.max_queue_depth,
        format_yara_state(&report.yara_status.state),
        report
            .yara_status
            .last_error
            .as_ref()
            .map(|error| format!(" ({error})"))
            .unwrap_or_default(),
        report.yara_status.rules_path.display(),
        report.yara_status.compile_attempts,
        report.yara_status.files_tracked,
    )
    .trim_end()
    .to_owned()
}

fn classify_status(
    pending_jobs: usize,
    yara_status: &claw_daemon::runtime::ipc::IpcYaraRuntimeStatus,
) -> DaemonStatusCode {
    if matches!(
        yara_status.state,
        IpcYaraRuntimeState::Failed | IpcYaraRuntimeState::Stale
    ) || yara_status.last_error.is_some()
    {
        DaemonStatusCode::Degraded
    } else if pending_jobs > 0 {
        DaemonStatusCode::Busy
    } else {
        DaemonStatusCode::Ready
    }
}

fn format_status_code(code: DaemonStatusCode) -> &'static str {
    match code {
        DaemonStatusCode::Ready => "ready",
        DaemonStatusCode::Busy => "busy",
        DaemonStatusCode::Degraded => "degraded",
    }
}

fn format_yara_state(state: &IpcYaraRuntimeState) -> &'static str {
    match state {
        IpcYaraRuntimeState::Disabled => "disabled",
        IpcYaraRuntimeState::Loaded => "loaded",
        IpcYaraRuntimeState::Stale => "stale",
        IpcYaraRuntimeState::Failed => "failed",
    }
}

fn format_event_kind(kind: IpcJobEventKind) -> &'static str {
    match kind {
        IpcJobEventKind::Submitted => "submitted",
        IpcJobEventKind::Deduplicated => "deduplicated",
        IpcJobEventKind::QueueFull => "queue_full",
        IpcJobEventKind::Cancelled => "cancelled",
        IpcJobEventKind::Started => "started",
        IpcJobEventKind::ActionsDispatched => "actions_dispatched",
        IpcJobEventKind::Finished => "finished",
        IpcJobEventKind::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use claw_daemon::runtime::ipc::{IpcYaraRuntimeState, IpcYaraRuntimeStatus};
    use std::path::PathBuf;

    #[test]
    fn classifies_ready_daemon_when_idle_and_yara_is_loaded() {
        let status = IpcYaraRuntimeStatus {
            enabled: true,
            rules_path: PathBuf::from("/tmp/rules"),
            state: IpcYaraRuntimeState::Loaded,
            compile_attempts: 1,
            files_tracked: 8,
            last_error: None,
        };

        assert_eq!(classify_status(0, &status), DaemonStatusCode::Ready);
    }

    #[test]
    fn classifies_busy_daemon_when_pending_jobs_exist() {
        let status = IpcYaraRuntimeStatus {
            enabled: true,
            rules_path: PathBuf::from("/tmp/rules"),
            state: IpcYaraRuntimeState::Loaded,
            compile_attempts: 1,
            files_tracked: 8,
            last_error: None,
        };

        assert_eq!(classify_status(3, &status), DaemonStatusCode::Busy);
    }

    #[test]
    fn classifies_degraded_daemon_when_yara_is_failed() {
        let status = IpcYaraRuntimeStatus {
            enabled: true,
            rules_path: PathBuf::from("/tmp/rules"),
            state: IpcYaraRuntimeState::Failed,
            compile_attempts: 2,
            files_tracked: 8,
            last_error: Some(String::from("compile error")),
        };

        assert_eq!(classify_status(0, &status), DaemonStatusCode::Degraded);
    }
}
