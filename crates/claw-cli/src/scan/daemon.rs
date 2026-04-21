// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::daemon_client::BlockingDaemonClient;
use claw_app::api;
use claw_app::{ClawError, domain::ScanTargetReport};
use claw_daemon::runtime::ipc::{
    IpcCommand, IpcEvent, IpcEventKind, IpcJobResult, IpcJobSource, IpcJobStatus, IpcScanRequest,
};
use std::{io, path::Path};

pub(crate) fn scan_target(
    path: &Path,
    recursive: bool,
    config: &api::AppConfig,
    ioc_database: Option<&api::IocDatabase>,
    daemon_bin: Option<&Path>,
) -> claw_app::Result<ScanTargetReport> {
    let mut client = match BlockingDaemonClient::connect(config) {
        Ok(client) => client,
        Err(_) => {
            let _ = crate::daemon::start(config, daemon_bin)?;
            BlockingDaemonClient::connect(config)?
        }
    };

    let submit_event = client.request(IpcCommand::Submit {
        request: IpcScanRequest::Target {
            path: path.to_path_buf(),
            recursive,
        },
        source: IpcJobSource::Cli,
        config: config.clone(),
        ioc_path: ioc_database
            .map(|database| database.source_path())
            .map(std::path::PathBuf::from),
    })?;

    let job_id = submitted_job_id(submit_event, config)?;

    let run_event = client.request(IpcCommand::RunUntilIdle)?;
    ensure_job_completed(run_event, job_id, config)?;

    let result_event = client.request(IpcCommand::QueryResult { job_id })?;
    report_from_result_event(result_event, job_id, config)
}

fn submitted_job_id(
    event: claw_daemon::runtime::ipc::IpcEventEnvelope,
    config: &api::AppConfig,
) -> claw_app::Result<u64> {
    match event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::Submitted { job_id },
        } => Ok(job_id),
        IpcEventKind::Completed {
            event: IpcEvent::QueueFull { max_depth },
        } => Err(io_error(
            config,
            format!("daemon queue is full (max depth {max_depth})"),
        )),
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon submit response: {other:?}"),
        )),
    }
}

fn ensure_job_completed(
    event: claw_daemon::runtime::ipc::IpcEventEnvelope,
    job_id: u64,
    config: &api::AppConfig,
) -> claw_app::Result<()> {
    match event.kind {
        IpcEventKind::Completed {
            event: IpcEvent::RunComplete { records },
        } => {
            let record = records
                .into_iter()
                .find(|record| record.job_id == job_id)
                .ok_or_else(|| io_error(config, "daemon did not return the submitted job"))?;

            match record.status {
                IpcJobStatus::Finished => Ok(()),
                IpcJobStatus::Failed => Err(io_error(config, "daemon reported scan failure")),
                IpcJobStatus::Cancelled => {
                    Err(io_error(config, "daemon cancelled the submitted job"))
                }
                status => Err(io_error(
                    config,
                    format!("unexpected daemon job status: {status:?}"),
                )),
            }
        }
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon run response: {other:?}"),
        )),
    }
}

fn report_from_result_event(
    event: claw_daemon::runtime::ipc::IpcEventEnvelope,
    job_id: u64,
    config: &api::AppConfig,
) -> claw_app::Result<ScanTargetReport> {
    match event.kind {
        IpcEventKind::Completed {
            event:
                IpcEvent::Result {
                    job_id: event_job_id,
                    result,
                },
        } => {
            if event_job_id != job_id {
                return Err(io_error(
                    config,
                    format!("daemon returned result for unexpected job {event_job_id}"),
                ));
            }

            let result = result.ok_or_else(|| io_error(config, "daemon returned no job result"))?;
            match result {
                IpcJobResult::Target(report) => Ok(report),
                IpcJobResult::File(report) => Ok(ScanTargetReport::SingleFile(report)),
                IpcJobResult::Directory(report) => Ok(ScanTargetReport::Directory(report)),
            }
        }
        IpcEventKind::Failed { message } => Err(io_error(config, message)),
        other => Err(io_error(
            config,
            format!("unexpected daemon result response: {other:?}"),
        )),
    }
}

fn io_error(config: &api::AppConfig, message: impl Into<String>) -> ClawError {
    ClawError::Io {
        path: claw_daemon::transport::endpoint_io_path(config),
        source: io::Error::other(message.into()),
    }
}
