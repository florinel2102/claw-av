// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::error::{ClientError, Result};
use claw_core::api::AppConfig;
use claw_daemon::transport::DaemonClient as TransportClient;
use claw_ipc::{
    DashboardSummary, FindingDrillDown, IpcBootstrapState, IpcCommand, IpcEvent, IpcEventEnvelope,
    IpcEventKind, IpcJobExecutionRecord, IpcJobResult, IpcJobSource, IpcJobStatus, IpcScanRequest,
    IpcSignatureImportResult, IpcYaraEngineCacheStatus, IpcYaraRuntimeStatus, QuarantineEntry,
    QuarantineEntryStatus, QuarantineExportResult, RulesValidationReport, ScanHistoryEvent,
    ScanHistoryHashEntry, ScanHistoryIndex, ScanHistorySearchQuery, ScanTargetReport,
};
use std::{path::PathBuf, time::Duration};
use tokio::time::timeout;

pub struct Client {
    inner: Option<TransportClient>,
}

impl Client {
    pub async fn connect(config: &AppConfig) -> Result<Self> {
        let inner = TransportClient::connect(config)
            .await
            .map_err(ClientError::from)?;
        Ok(Self { inner: Some(inner) })
    }

    pub async fn reconnect(&mut self, config: &AppConfig) -> Result<()> {
        let inner = TransportClient::connect(config)
            .await
            .map_err(ClientError::from)?;
        self.inner = Some(inner);
        Ok(())
    }

    pub async fn request(&mut self, command: IpcCommand) -> Result<IpcEventEnvelope> {
        let mut client = self.inner.take().ok_or(ClientError::NotConnected)?;
        match client.request(command).await {
            Ok(event) => {
                self.inner = Some(client);
                Ok(event)
            }
            Err(error) => Err(ClientError::from(error)),
        }
    }

    pub async fn request_with_timeout(
        &mut self,
        command: IpcCommand,
        timeout_duration: Duration,
    ) -> Result<IpcEventEnvelope> {
        let mut client = self.inner.take().ok_or(ClientError::NotConnected)?;
        match timeout(timeout_duration, client.request(command)).await {
            Ok(Ok(event)) => {
                self.inner = Some(client);
                Ok(event)
            }
            Ok(Err(error)) => Err(ClientError::from(error)),
            Err(_) => Err(ClientError::Timeout {
                timeout: timeout_duration,
            }),
        }
    }

    pub async fn load_bootstrap_state(&mut self) -> Result<IpcBootstrapState> {
        match self.request(IpcCommand::LoadBootstrapState).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::BootstrapState { state },
            } => Ok(state),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "load_bootstrap_state",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "load_bootstrap_state",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn open_event_stream(config: &AppConfig) -> Result<crate::EventSubscription> {
        let client = TransportClient::connect(config)
            .await
            .map_err(ClientError::from)?;
        client.subscribe_events().await.map_err(ClientError::from)
    }

    pub async fn submit_scan(
        &mut self,
        request: IpcScanRequest,
        source: IpcJobSource,
        config: AppConfig,
        ioc_path: Option<PathBuf>,
    ) -> Result<u64> {
        match self
            .request(IpcCommand::Submit {
                request,
                source,
                config,
                ioc_path,
            })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::Submitted { job_id },
            } => Ok(job_id),
            IpcEventKind::Completed {
                event: IpcEvent::QueueFull { max_depth },
            } => Err(ClientError::QueueFull { max_depth }),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "submit",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "submit",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn cancel_job(&mut self, job_id: u64) -> Result<Option<IpcJobExecutionRecord>> {
        match self.request(IpcCommand::Cancel { job_id }).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::Cancelled { record },
            } => Ok(record),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "cancel",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "cancel",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn run_until_idle(&mut self) -> Result<Vec<IpcJobExecutionRecord>> {
        match self.request(IpcCommand::RunUntilIdle).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::RunComplete { records },
            } => Ok(records),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "run_until_idle",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "run_until_idle",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn query_status(&mut self, job_id: u64) -> Result<Option<IpcJobStatus>> {
        match self.request(IpcCommand::QueryStatus { job_id }).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::Status { status, .. },
            } => Ok(status),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "query_status",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "query_status",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn query_result(&mut self, job_id: u64) -> Result<Option<IpcJobResult>> {
        match self.request(IpcCommand::QueryResult { job_id }).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::Result { result, .. },
            } => Ok(result),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "query_result",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "query_result",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn query_failure(&mut self, job_id: u64) -> Result<Option<String>> {
        match self
            .request(IpcCommand::QueryFailure { job_id })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::Failure { message, .. },
            } => Ok(message),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "query_failure",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "query_failure",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn query_yara_status(&mut self) -> Result<IpcYaraRuntimeStatus> {
        match self.request(IpcCommand::QueryYaraStatus).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::YaraStatus { status },
            } => Ok(status),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "query_yara_status",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "query_yara_status",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn query_runtime_health(&mut self) -> Result<claw_ipc::IpcRuntimeHealth> {
        match self.request(IpcCommand::QueryRuntimeHealth).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::RuntimeHealth { health },
            } => Ok(health),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "query_runtime_health",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "query_runtime_health",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn import_signature_database(
        &mut self,
        path: PathBuf,
    ) -> Result<IpcSignatureImportResult> {
        match self
            .request(IpcCommand::ImportSignatureDatabase { path })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::SignatureDatabaseImported { result },
            } => Ok(result),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "import_signature_database",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "import_signature_database",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn validate_rules(&mut self) -> Result<RulesValidationReport> {
        match self.request(IpcCommand::ValidateRules).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::RulesValidated { report },
            } => Ok(report),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "validate_rules",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "validate_rules",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn inspect_yara_engine_cache(&mut self) -> Result<Option<IpcYaraEngineCacheStatus>> {
        match self.request(IpcCommand::InspectYaraEngineCache).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::YaraEngineCacheInspected { status },
            } => Ok(status),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "inspect_yara_engine_cache",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "inspect_yara_engine_cache",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn refresh_yara_engine_cache(&mut self) -> Result<Option<IpcYaraEngineCacheStatus>> {
        match self.request(IpcCommand::RefreshYaraEngineCache).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::YaraEngineCacheRefreshed { status },
            } => Ok(status),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "refresh_yara_engine_cache",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "refresh_yara_engine_cache",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn list_history_index(&mut self) -> Result<ScanHistoryIndex> {
        match self.request(IpcCommand::LoadHistoryIndex).await?.kind {
            IpcEventKind::Completed {
                event: IpcEvent::HistoryIndex { index },
            } => Ok(index),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "list_history_index",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "list_history_index",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn load_dashboard_summary(
        &mut self,
        window_days: Option<usize>,
    ) -> Result<DashboardSummary> {
        match self
            .request(IpcCommand::LoadDashboardSummary { window_days })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::DashboardSummary { summary },
            } => Ok(summary),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "load_dashboard_summary",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "load_dashboard_summary",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn search_history(
        &mut self,
        query: ScanHistorySearchQuery,
    ) -> Result<Vec<ScanHistoryEvent>> {
        match self
            .request(IpcCommand::SearchHistory { query })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::HistorySearchResults { events },
            } => Ok(events),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "search_history",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "search_history",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn load_finding_drill_down(
        &mut self,
        scan_id: String,
        file_path: PathBuf,
        finding_id: String,
    ) -> Result<FindingDrillDown> {
        match self
            .request(IpcCommand::LoadFindingDrillDown {
                scan_id,
                file_path,
                finding_id,
            })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::FindingDrillDown { drill_down },
            } => Ok(drill_down),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "load_finding_drill_down",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "load_finding_drill_down",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn list_history_event(
        &mut self,
        scan_id: String,
    ) -> Result<Option<ScanHistoryEvent>> {
        match self
            .request(IpcCommand::LoadHistoryEvent { scan_id })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::HistoryEvent { event, .. },
            } => Ok(event),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "list_history_event",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "list_history_event",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn list_history_hash_entry(
        &mut self,
        sha256: String,
    ) -> Result<Option<ScanHistoryHashEntry>> {
        match self
            .request(IpcCommand::LoadHistoryHashEntry { sha256 })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::HistoryHashEntry { entry, .. },
            } => Ok(entry),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "list_history_hash_entry",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "list_history_hash_entry",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn list_quarantine_entries(
        &mut self,
        limit: Option<usize>,
        status: Option<QuarantineEntryStatus>,
    ) -> Result<Vec<QuarantineEntry>> {
        match self
            .request(IpcCommand::ListQuarantineEntries { limit, status })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::QuarantineEntries { entries },
            } => Ok(entries),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "list_quarantine_entries",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "list_quarantine_entries",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn load_quarantine_entry(
        &mut self,
        artifact_id: String,
    ) -> Result<Option<QuarantineEntry>> {
        match self
            .request(IpcCommand::LoadQuarantineEntry { artifact_id })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::QuarantineLoaded { entry, .. },
            } => Ok(entry),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "load_quarantine_entry",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "load_quarantine_entry",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn restore_quarantine_entry(
        &mut self,
        artifact_id: String,
        output: Option<PathBuf>,
    ) -> Result<PathBuf> {
        match self
            .request(IpcCommand::RestoreQuarantineEntry {
                artifact_id,
                output,
            })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::QuarantineRestored { path, .. },
            } => Ok(path),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "restore_quarantine_entry",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "restore_quarantine_entry",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn export_quarantine_entry(
        &mut self,
        artifact_id: String,
        output: Option<PathBuf>,
    ) -> Result<QuarantineExportResult> {
        match self
            .request(IpcCommand::ExportQuarantineEntry {
                artifact_id,
                output,
            })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::QuarantineExported { result, .. },
            } => Ok(result),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "export_quarantine_entry",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "export_quarantine_entry",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn delete_quarantine_entry(
        &mut self,
        artifact_id: String,
    ) -> Result<QuarantineEntry> {
        match self
            .request(IpcCommand::DeleteQuarantineEntry { artifact_id })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::QuarantineDeleted { entry, .. },
            } => Ok(entry),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "delete_quarantine_entry",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "delete_quarantine_entry",
                message: format!("{other:?}"),
            }),
        }
    }

    pub async fn rescan_quarantine_entry(
        &mut self,
        artifact_id: String,
    ) -> Result<ScanTargetReport> {
        match self
            .request(IpcCommand::RescanQuarantineEntry { artifact_id })
            .await?
            .kind
        {
            IpcEventKind::Completed {
                event: IpcEvent::QuarantineRescanned { report, .. },
            } => Ok(report),
            IpcEventKind::Failed { message } => Err(ClientError::DaemonFailed {
                operation: "rescan_quarantine_entry",
                message,
            }),
            other => Err(ClientError::UnexpectedResponse {
                operation: "rescan_quarantine_entry",
                message: format!("{other:?}"),
            }),
        }
    }
}
