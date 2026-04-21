// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod analysis_target;
mod archive_metadata;
mod batch_scan_report;
mod dashboard_summary;
mod elf_metadata;
mod elf_segment;
mod elf_source;
mod engine_confidence;
mod engine_contribution_summary;
mod engine_decision_weights;
mod evidence;
mod file_context;
mod finding;
mod finding_attribution;
mod finding_drill_down;
mod finding_semantic_role;
mod macho_metadata;
mod macho_segment;
mod macho_slice;
mod macho_source;
mod parse_source_strategy;
mod pe_import;
mod pe_metadata;
mod pe_resource;
mod pe_section;
mod pe_source;
mod pe_version_info;
mod quarantine_entry;
mod quarantine_export_result;
mod rules_validation_report;
mod sandbox_trace;
mod scan_comparison;
mod scan_decision;
mod scan_history;
mod scan_history_search;
mod scan_issue;
mod scan_report;
mod scan_target_report;
mod script_kind;
mod severity;
mod utc_timestamp;
mod verdict;
mod verdict_thresholds;
mod yara_match;
mod yara_namespace_summary;

pub use analysis_target::{AnalysisTarget, AnalysisTargetKind, TargetPlatform};
pub use archive_metadata::{ArchiveKind, ArchiveMetadata};
#[allow(unused_imports)]
pub use batch_scan_report::{BatchScanReport, BatchSummary};
pub use dashboard_summary::{
    DashboardFamilySummary, DashboardSummary, DashboardTodaySummary, DashboardVerdictTrendPoint,
};
pub use elf_metadata::ElfMetadata;
pub use elf_segment::ElfSegment;
pub use elf_source::ElfSource;
pub use engine_confidence::{ConfidenceLevel, EngineConfidence, EngineConfidenceTopic};
pub use engine_contribution_summary::EngineContributionSummary;
pub use engine_decision_weights::EngineDecisionWeights;
#[allow(unused_imports)]
pub use evidence::{Evidence, EvidenceDetail, EvidenceKind};
pub use file_context::FileContext;
pub use finding::Finding;
pub use finding_attribution::{DetectionEngine, DetectionFamily, FindingAttribution, FindingScope};
pub use finding_drill_down::FindingDrillDown;
pub use finding_semantic_role::FindingSemanticRole;
pub use macho_metadata::MachoMetadata;
pub use macho_segment::MachoSegment;
pub use macho_slice::MachoSlice;
pub use macho_source::MachoSource;
pub use parse_source_strategy::{ParseSourceStrategy, ParseSourceTagged};
pub use pe_import::PeImport;
pub use pe_metadata::PeMetadata;
pub use pe_resource::PeResource;
pub use pe_section::PeSection;
pub use pe_source::PeSource;
pub use pe_version_info::PeVersionInfo;
pub use quarantine_entry::{
    QuarantineAuditAction, QuarantineAuditEntry, QuarantineDetectorSnapshot, QuarantineEntry,
    QuarantineEntryStatus, QuarantineRescanSnapshot,
};
pub use quarantine_export_result::QuarantineExportResult;
pub use rules_validation_report::{
    RulesValidationIssue, RulesValidationLevel, RulesValidationReport,
};
pub use sandbox_trace::{
    SandboxEventKind, SandboxStopReason, SandboxTrace, SandboxTraceEvent, SandboxTraceRecord,
};
pub use scan_comparison::ScanComparison;
pub use scan_decision::{ScanDecision, WeightedScanDecision};
pub use scan_history::{
    ScanHistoryEvent, ScanHistoryFileRecord, ScanHistoryHashEntry, ScanHistoryIndex,
    ScanHistoryIssueRecord, ScanHistoryPathRecord, ScanHistoryReportType, ScanHistorySummary,
};
pub use scan_history_search::ScanHistorySearchQuery;
pub use scan_issue::{ScanIssue, ScanIssueKind};
pub use scan_report::ScanReport;
pub use scan_target_report::ScanTargetReport;
pub use script_kind::ScriptKind;
pub use severity::Severity;
pub use utc_timestamp::UtcTimestamp;
pub use verdict::Verdict;
pub use verdict_thresholds::VerdictThresholds;
pub use yara_match::{YaraMatch, YaraValueSource};
pub use yara_namespace_summary::YaraNamespaceSummary;
