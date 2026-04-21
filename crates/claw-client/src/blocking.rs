// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{AppConfig, Client, ClientError, Result};
use claw_ipc::{
    DashboardSummary, FindingDrillDown, IpcBootstrapState, IpcCommand, IpcEventEnvelope,
    IpcJobExecutionRecord, IpcJobResult, IpcJobSource, IpcJobStatus, IpcScanRequest,
    IpcSignatureImportResult, IpcYaraEngineCacheStatus, IpcYaraRuntimeStatus, QuarantineEntry,
    QuarantineEntryStatus, QuarantineExportResult, RulesValidationReport, ScanHistoryEvent,
    ScanHistoryHashEntry, ScanHistoryIndex, ScanHistorySearchQuery, ScanTargetReport,
};
use std::{path::PathBuf, time::Duration};
use tokio::runtime::Runtime;

pub struct BlockingClient {
    runtime: Runtime,
    client: Client,
}

impl BlockingClient {
    pub fn connect(config: &AppConfig) -> Result<Self> {
        let runtime = Runtime::new().map_err(|source| {
            ClientError::Transport(claw_core::ClawError::Io {
                path: claw_daemon::transport::endpoint_io_path(config),
                source,
            })
        })?;
        let client = runtime.block_on(Client::connect(config))?;

        Ok(Self { runtime, client })
    }

    pub fn reconnect(&mut self, config: &AppConfig) -> Result<()> {
        self.runtime.block_on(self.client.reconnect(config))
    }

    pub fn request(&mut self, command: IpcCommand) -> Result<IpcEventEnvelope> {
        self.runtime.block_on(self.client.request(command))
    }

    pub fn request_with_timeout(
        &mut self,
        command: IpcCommand,
        timeout: Duration,
    ) -> Result<IpcEventEnvelope> {
        self.runtime
            .block_on(self.client.request_with_timeout(command, timeout))
    }

    pub fn cancel_job(&mut self, job_id: u64) -> Result<Option<IpcJobExecutionRecord>> {
        self.runtime.block_on(self.client.cancel_job(job_id))
    }

    pub fn submit_scan(
        &mut self,
        request: IpcScanRequest,
        source: IpcJobSource,
        config: AppConfig,
        ioc_path: Option<PathBuf>,
    ) -> Result<u64> {
        self.runtime
            .block_on(self.client.submit_scan(request, source, config, ioc_path))
    }

    pub fn run_until_idle(&mut self) -> Result<Vec<IpcJobExecutionRecord>> {
        self.runtime.block_on(self.client.run_until_idle())
    }

    pub fn query_status(&mut self, job_id: u64) -> Result<Option<IpcJobStatus>> {
        self.runtime.block_on(self.client.query_status(job_id))
    }

    pub fn query_result(&mut self, job_id: u64) -> Result<Option<IpcJobResult>> {
        self.runtime.block_on(self.client.query_result(job_id))
    }

    pub fn query_failure(&mut self, job_id: u64) -> Result<Option<String>> {
        self.runtime.block_on(self.client.query_failure(job_id))
    }

    pub fn query_yara_status(&mut self) -> Result<IpcYaraRuntimeStatus> {
        self.runtime.block_on(self.client.query_yara_status())
    }

    pub fn query_runtime_health(&mut self) -> Result<claw_ipc::IpcRuntimeHealth> {
        self.runtime.block_on(self.client.query_runtime_health())
    }

    pub fn load_bootstrap_state(&mut self) -> Result<IpcBootstrapState> {
        self.runtime.block_on(self.client.load_bootstrap_state())
    }

    pub fn import_signature_database(&mut self, path: PathBuf) -> Result<IpcSignatureImportResult> {
        self.runtime
            .block_on(self.client.import_signature_database(path))
    }

    pub fn validate_rules(&mut self) -> Result<RulesValidationReport> {
        self.runtime.block_on(self.client.validate_rules())
    }

    pub fn inspect_yara_engine_cache(&mut self) -> Result<Option<IpcYaraEngineCacheStatus>> {
        self.runtime
            .block_on(self.client.inspect_yara_engine_cache())
    }

    pub fn refresh_yara_engine_cache(&mut self) -> Result<Option<IpcYaraEngineCacheStatus>> {
        self.runtime
            .block_on(self.client.refresh_yara_engine_cache())
    }

    pub fn list_history_index(&mut self) -> Result<ScanHistoryIndex> {
        self.runtime.block_on(self.client.list_history_index())
    }

    pub fn load_dashboard_summary(
        &mut self,
        window_days: Option<usize>,
    ) -> Result<DashboardSummary> {
        self.runtime
            .block_on(self.client.load_dashboard_summary(window_days))
    }

    pub fn search_history(
        &mut self,
        query: ScanHistorySearchQuery,
    ) -> Result<Vec<ScanHistoryEvent>> {
        self.runtime.block_on(self.client.search_history(query))
    }

    pub fn load_finding_drill_down(
        &mut self,
        scan_id: String,
        file_path: PathBuf,
        finding_id: String,
    ) -> Result<FindingDrillDown> {
        self.runtime.block_on(
            self.client
                .load_finding_drill_down(scan_id, file_path, finding_id),
        )
    }

    pub fn list_history_event(&mut self, scan_id: String) -> Result<Option<ScanHistoryEvent>> {
        self.runtime
            .block_on(self.client.list_history_event(scan_id))
    }

    pub fn list_history_hash_entry(
        &mut self,
        sha256: String,
    ) -> Result<Option<ScanHistoryHashEntry>> {
        self.runtime
            .block_on(self.client.list_history_hash_entry(sha256))
    }

    pub fn list_quarantine_entries(
        &mut self,
        limit: Option<usize>,
        status: Option<QuarantineEntryStatus>,
    ) -> Result<Vec<QuarantineEntry>> {
        self.runtime
            .block_on(self.client.list_quarantine_entries(limit, status))
    }

    pub fn load_quarantine_entry(
        &mut self,
        artifact_id: String,
    ) -> Result<Option<QuarantineEntry>> {
        self.runtime
            .block_on(self.client.load_quarantine_entry(artifact_id))
    }

    pub fn restore_quarantine_entry(
        &mut self,
        artifact_id: String,
        output: Option<PathBuf>,
    ) -> Result<PathBuf> {
        self.runtime
            .block_on(self.client.restore_quarantine_entry(artifact_id, output))
    }

    pub fn export_quarantine_entry(
        &mut self,
        artifact_id: String,
        output: Option<PathBuf>,
    ) -> Result<QuarantineExportResult> {
        self.runtime
            .block_on(self.client.export_quarantine_entry(artifact_id, output))
    }

    pub fn delete_quarantine_entry(&mut self, artifact_id: String) -> Result<QuarantineEntry> {
        self.runtime
            .block_on(self.client.delete_quarantine_entry(artifact_id))
    }

    pub fn rescan_quarantine_entry(&mut self, artifact_id: String) -> Result<ScanTargetReport> {
        self.runtime
            .block_on(self.client.rescan_quarantine_entry(artifact_id))
    }
}
