// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::{config::AppConfig, pipeline},
    domain::{BatchScanReport, ScanReport, ScanTargetReport},
    error::Result,
    infra::ioc_loader::IocDatabase,
};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryScanProgressPhase {
    Started,
    Running,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryScanProgress {
    pub target_path: PathBuf,
    pub recursive: bool,
    pub phase: DirectoryScanProgressPhase,
    pub processed_entries: usize,
    pub discovered_files: usize,
    pub scanned_files: usize,
    pub issues: usize,
    pub current_path: Option<PathBuf>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn scan_target(path: &Path, recursive: bool) -> Result<ScanTargetReport> {
    scan_target_with_iocs_and_config(path, recursive, None, &default_app_config())
}

#[allow(dead_code)]
pub fn scan_target_with_iocs(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
) -> Result<ScanTargetReport> {
    scan_target_with_iocs_and_config(path, recursive, ioc_database, &default_app_config())
}

pub fn scan_target_with_iocs_and_config(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<ScanTargetReport> {
    pipeline::scan_target(path, recursive, ioc_database, config)
}

pub fn scan_target_with_iocs_and_config_progress<F>(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<ScanTargetReport>
where
    F: FnMut(DirectoryScanProgress),
{
    pipeline::scan_target_with_progress(path, recursive, ioc_database, config, progress)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn scan_file(path: &Path) -> Result<ScanReport> {
    scan_file_with_iocs_and_config(path, None, &default_app_config())
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn scan_file_with_iocs(path: &Path, ioc_database: Option<&IocDatabase>) -> Result<ScanReport> {
    scan_file_with_iocs_and_config(path, ioc_database, &default_app_config())
}

pub fn scan_file_with_iocs_and_config(
    path: &Path,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<ScanReport> {
    pipeline::scan_file(path, ioc_database, config)
}

pub fn scan_file_with_iocs_and_config_progress<F>(
    path: &Path,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<ScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    pipeline::scan_file_with_progress(path, ioc_database, config, progress)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn scan_directory(path: &Path, recursive: bool) -> Result<BatchScanReport> {
    scan_directory_with_iocs_and_config(path, recursive, None, &default_app_config())
}

#[allow(dead_code)]
pub fn scan_directory_with_iocs(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
) -> Result<BatchScanReport> {
    scan_directory_with_iocs_and_config(path, recursive, ioc_database, &default_app_config())
}

pub fn scan_directory_with_iocs_and_config(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Result<BatchScanReport> {
    pipeline::scan_directory(path, recursive, ioc_database, config)
}

#[allow(dead_code)]
pub fn scan_directory_with_iocs_and_config_progress<F>(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> Result<BatchScanReport>
where
    F: FnMut(DirectoryScanProgress),
{
    pipeline::scan_directory_with_progress(path, recursive, ioc_database, config, progress)
}

#[cfg(not(test))]
fn default_app_config() -> AppConfig {
    AppConfig::default()
}

#[cfg(test)]
fn default_app_config() -> AppConfig {
    let mut config = AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    config
}

#[cfg(test)]
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}
