// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{ScannerRuntime, target};
use crate::{
    Result,
    app::config::AppConfig,
    app::scan_service::DirectoryScanProgress,
    domain::{BatchScanReport, ScanReport, ScanTargetReport, UtcTimestamp},
    infra::ioc_loader::IocDatabase,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanRequest<'a> {
    Target { path: &'a Path, recursive: bool },
    File { path: &'a Path },
    Directory { path: &'a Path, recursive: bool },
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanRequestOwned {
    Target { path: PathBuf, recursive: bool },
    File { path: PathBuf },
    Directory { path: PathBuf, recursive: bool },
}

#[allow(dead_code)]
impl ScanRequestOwned {
    pub fn as_borrowed(&self) -> ScanRequest<'_> {
        match self {
            Self::Target { path, recursive } => ScanRequest::Target {
                path: path.as_path(),
                recursive: *recursive,
            },
            Self::File { path } => ScanRequest::File {
                path: path.as_path(),
            },
            Self::Directory { path, recursive } => ScanRequest::Directory {
                path: path.as_path(),
                recursive: *recursive,
            },
        }
    }
}

impl<'a> From<ScanRequest<'a>> for ScanRequestOwned {
    fn from(value: ScanRequest<'a>) -> Self {
        match value {
            ScanRequest::Target { path, recursive } => Self::Target {
                path: path.to_path_buf(),
                recursive,
            },
            ScanRequest::File { path } => Self::File {
                path: path.to_path_buf(),
            },
            ScanRequest::Directory { path, recursive } => Self::Directory {
                path: path.to_path_buf(),
                recursive,
            },
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JobId(pub u64);

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStatus {
    Queued,
    Running,
    Finished,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobSource {
    Cli,
    Watcher,
    DaemonApi,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSummary {
    pub job_id: JobId,
    pub status: JobStatus,
    pub request: ScanRequestOwned,
    pub source: JobSource,
    pub submitted_at: UtcTimestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result_type", content = "result", rename_all = "snake_case")]
pub enum JobResult {
    Target(ScanTargetReport),
    File(ScanReport),
    Directory(BatchScanReport),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct QueuedScanJob {
    pub id: JobId,
    pub request: ScanRequestOwned,
    #[allow(dead_code)]
    pub enqueued_at: UtcTimestamp,
}

pub(crate) struct ScanJob<'a> {
    request: ScanRequest<'a>,
    runtime: ScannerRuntime<'a>,
}

impl<'a> ScanJob<'a> {
    pub(crate) fn load(
        request: ScanRequest<'a>,
        config: &'a AppConfig,
        ioc_database: Option<&'a IocDatabase>,
    ) -> Result<Self> {
        Ok(Self {
            request,
            runtime: ScannerRuntime::load(config, ioc_database)?,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn load_owned(
        request: &'a ScanRequestOwned,
        config: &'a AppConfig,
        ioc_database: Option<&'a IocDatabase>,
    ) -> Result<Self> {
        Self::load(request.as_borrowed(), config, ioc_database)
    }

    pub(crate) fn execute_with_progress<F>(&'a self, progress: &mut F) -> Result<JobResult>
    where
        F: FnMut(DirectoryScanProgress),
    {
        match self.request {
            ScanRequest::Target { path, recursive } => {
                target::execute_scan_target(path, recursive, self.runtime.resources(), progress)
                    .map(JobResult::Target)
            }
            ScanRequest::File { path } => {
                target::execute_scan_file(path, self.runtime.resources(), progress)
                    .map(JobResult::File)
            }
            ScanRequest::Directory { path, recursive } => {
                target::execute_scan_directory(path, recursive, self.runtime.resources(), progress)
                    .map(JobResult::Directory)
            }
        }
    }

    pub(crate) fn execute(&'a self) -> Result<JobResult> {
        let mut progress = |_progress: DirectoryScanProgress| {};
        self.execute_with_progress(&mut progress)
    }
}

pub(crate) fn scan_request(
    request: &ScanRequestOwned,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<JobResult> {
    ScanJob::load_owned(request, config, ioc_database)?.execute()
}

pub(crate) fn scan_request_with_progress<F>(
    request: &ScanRequestOwned,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<JobResult>
where
    F: FnMut(DirectoryScanProgress),
{
    ScanJob::load_owned(request, config, ioc_database)?.execute_with_progress(progress)
}

pub(crate) fn scan_target(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<ScanTargetReport> {
    match scan_request(
        &ScanRequestOwned::Target {
            path: path.to_path_buf(),
            recursive,
        },
        ioc_database,
        config,
    )? {
        JobResult::Target(report) => Ok(report),
        _ => unreachable!("target request should produce target report"),
    }
}

pub(crate) fn scan_target_with_progress<F>(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<ScanTargetReport>
where
    F: FnMut(DirectoryScanProgress),
{
    match scan_request_with_progress(
        &ScanRequestOwned::Target {
            path: path.to_path_buf(),
            recursive,
        },
        ioc_database,
        config,
        progress,
    )? {
        JobResult::Target(report) => Ok(report),
        _ => unreachable!("target request should produce target report"),
    }
}

pub(crate) fn scan_file(
    path: &Path,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<ScanReport> {
    match scan_request(
        &ScanRequestOwned::File {
            path: path.to_path_buf(),
        },
        ioc_database,
        config,
    )? {
        JobResult::File(report) => Ok(report),
        _ => unreachable!("file request should produce file report"),
    }
}

pub(crate) fn scan_file_with_progress<F>(
    path: &Path,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<ScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    match scan_request_with_progress(
        &ScanRequestOwned::File {
            path: path.to_path_buf(),
        },
        ioc_database,
        config,
        progress,
    )? {
        JobResult::File(report) => Ok(report),
        _ => unreachable!("file request should produce file report"),
    }
}

pub(crate) fn scan_directory(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<BatchScanReport> {
    match scan_request(
        &ScanRequestOwned::Directory {
            path: path.to_path_buf(),
            recursive,
        },
        ioc_database,
        config,
    )? {
        JobResult::Directory(report) => Ok(report),
        _ => unreachable!("directory request should produce batch report"),
    }
}

#[allow(dead_code)]
pub(crate) fn scan_directory_with_progress<F>(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<BatchScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    match scan_request_with_progress(
        &ScanRequestOwned::Directory {
            path: path.to_path_buf(),
            recursive,
        },
        ioc_database,
        config,
        progress,
    )? {
        JobResult::Directory(report) => Ok(report),
        _ => unreachable!("directory request should produce batch report"),
    }
}
