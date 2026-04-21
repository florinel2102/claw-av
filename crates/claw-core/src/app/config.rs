// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::scan_profile::ScanProfile,
    domain::{DetectionFamily, EngineDecisionWeights, Severity, Verdict, VerdictThresholds},
};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct AppConfig {
    pub scan: ScanConfig,
    pub sandbox: SandboxConfig,
    pub watch: WatchConfig,
    pub scoring: VerdictThresholds,
    pub decision: DecisionConfig,
    pub policy: PolicyConfig,
    pub actions: ActionConfig,
    pub history: HistoryConfig,
    pub daemon: DaemonConfig,
    pub quarantine: QuarantineConfig,
    pub rules: RulesConfig,
    pub yara: YaraConfig,
    pub detectors: DetectorConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SandboxConfig {
    pub enabled: bool,
    pub budget: SandboxBudgetConfig,
    pub escalation: SandboxEscalationConfig,
    pub decision: SandboxDecisionConfig,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            budget: SandboxBudgetConfig::default(),
            escalation: SandboxEscalationConfig::default(),
            decision: SandboxDecisionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SandboxBudgetConfig {
    pub max_duration_ms: u64,
    pub max_steps: u64,
    pub max_memory_bytes: u64,
}

impl Default for SandboxBudgetConfig {
    fn default() -> Self {
        Self {
            max_duration_ms: 1_500,
            max_steps: 250_000,
            max_memory_bytes: 128 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SandboxEscalationConfig {
    pub min_verdict: Verdict,
    pub max_samples_per_scan: usize,
    pub families: Vec<DetectionFamily>,
}

impl Default for SandboxEscalationConfig {
    fn default() -> Self {
        Self {
            min_verdict: Verdict::Suspicious,
            max_samples_per_scan: 8,
            families: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SandboxDecisionConfig {
    pub max_score_delta: u32,
}

impl Default for SandboxDecisionConfig {
    fn default() -> Self {
        Self {
            max_score_delta: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct DecisionConfig {
    pub engine_weights: EngineDecisionWeights,
    pub use_weighted_as_primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ScanConfig {
    pub max_file_size_mb: Option<u64>,
    pub profile: Option<ScanProfile>,
    pub archive_recursion_depth: usize,
    pub archive_entry_limit: usize,
    pub archive_total_unpacked_mb: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size_mb: None,
            profile: None,
            archive_recursion_depth: 1,
            archive_entry_limit: 512,
            archive_total_unpacked_mb: 64,
        }
    }
}

impl ScanConfig {
    pub fn max_file_size_bytes(&self) -> Option<u64> {
        self.max_file_size_mb
            .map(|value| value.saturating_mul(1024 * 1024))
    }

    pub fn archive_total_unpacked_bytes(&self) -> u64 {
        self.archive_total_unpacked_mb.saturating_mul(1024 * 1024)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct WatchConfig {
    pub enabled: bool,
    pub paths: Vec<PathBuf>,
    pub recursive: bool,
    pub debounce_ms: u64,
    pub rescan_cooldown_ms: u64,
    pub prefer_polling: bool,
    pub poll_interval_ms: u64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            recursive: true,
            debounce_ms: 300,
            rescan_cooldown_ms: 0,
            prefer_polling: false,
            poll_interval_ms: 1_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct PolicyConfig {
    pub allowlist_hashes: Vec<String>,
    pub allowlist_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ActionConfig {
    pub dry_run: bool,
    pub quarantine_min_verdict: Verdict,
    pub alert_min_verdict: Verdict,
}

impl Default for ActionConfig {
    fn default() -> Self {
        Self {
            dry_run: false,
            quarantine_min_verdict: Verdict::Suspicious,
            alert_min_verdict: Verdict::Suspicious,
        }
    }
}

impl PolicyConfig {
    pub fn is_hash_allowlisted(&self, sha256: &str) -> bool {
        self.allowlist_hashes.iter().any(|candidate| {
            let normalized = candidate.trim();
            normalized.len() == 64
                && normalized
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
                && normalized.eq_ignore_ascii_case(sha256)
        })
    }

    pub fn is_path_allowlisted(&self, path: &Path) -> bool {
        let observed = normalize_observed_path(path);
        self.allowlist_paths
            .iter()
            .filter_map(|candidate| normalize_configured_allowlist_path(candidate))
            .any(|candidate| candidate == observed)
    }
}

fn normalize_configured_allowlist_path(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some((outer_path, inner_path)) = split_virtual_path(trimmed) {
        let normalized_outer = normalize_real_path(Path::new(outer_path.trim()));
        let normalized_inner = normalize_virtual_inner_path(inner_path);
        return Some(format!("{normalized_outer}::{normalized_inner}"));
    }

    Some(normalize_real_path(Path::new(trimmed)))
}

fn normalize_observed_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some((outer_path, inner_path)) = split_virtual_path(raw.as_ref()) {
        return format!(
            "{}::{}",
            normalize_path_separators(outer_path),
            normalize_virtual_inner_path(inner_path)
        );
    }

    normalize_path_separators(raw.as_ref())
}

fn split_virtual_path(value: &str) -> Option<(&str, &str)> {
    value.split_once("::")
}

fn normalize_real_path(path: &Path) -> String {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let normalized = fs::canonicalize(&absolute).unwrap_or(absolute);
    normalize_path_separators(normalized.to_string_lossy().as_ref())
}

fn normalize_virtual_inner_path(value: &str) -> String {
    value.trim().trim_start_matches('/').replace('\\', "/")
}

fn normalize_path_separators(value: &str) -> String {
    value.replace('\\', "/")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HistoryConfig {
    pub path: PathBuf,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            path: crate::infra::paths::default_history_path(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DaemonConfig {
    pub max_queue_depth: usize,
    pub recent_jobs_limit: usize,
    pub daemon_events_max_records: usize,
    pub daemon_events_prune_interval: usize,
    pub runtime_dir: PathBuf,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            max_queue_depth: 128,
            recent_jobs_limit: 256,
            daemon_events_max_records: 50_000,
            daemon_events_prune_interval: 64,
            runtime_dir: crate::infra::paths::default_runtime_dir(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct QuarantineConfig {
    pub path: PathBuf,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            path: crate::infra::paths::default_quarantine_path(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RulesConfig {
    pub path: PathBuf,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("rules"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct YaraConfig {
    pub enabled: bool,
}

impl Default for YaraConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct DetectorConfig {
    pub pe: PeDetectorConfig,
    pub flags: DetectorFlagsConfig,
    pub profile_overrides: DetectorProfileOverridesConfig,
}

impl DetectorConfig {
    pub fn is_detector_enabled(
        &self,
        detector_id: &str,
        profile: ScanProfile,
        default_enabled: bool,
    ) -> bool {
        let normalized_id = normalize_detector_id(detector_id);
        let profile_flags = self.profile_overrides.for_profile(profile);

        if list_contains_detector_id(&profile_flags.enabled, normalized_id) {
            return true;
        }

        if list_contains_detector_id(&profile_flags.disabled, normalized_id) {
            return false;
        }

        if list_contains_detector_id(&self.flags.enabled, normalized_id) {
            return true;
        }

        if list_contains_detector_id(&self.flags.disabled, normalized_id) {
            return false;
        }

        default_enabled
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct DetectorFlagsConfig {
    pub enabled: Vec<String>,
    pub disabled: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct DetectorProfileOverridesConfig {
    pub balanced: DetectorFlagsConfig,
    pub strict: DetectorFlagsConfig,
    pub paranoid: DetectorFlagsConfig,
}

impl DetectorProfileOverridesConfig {
    fn for_profile(&self, profile: ScanProfile) -> &DetectorFlagsConfig {
        match profile {
            ScanProfile::Balanced => &self.balanced,
            ScanProfile::Strict => &self.strict,
            ScanProfile::Paranoid => &self.paranoid,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PeDetectorConfig {
    pub high_entropy_threshold: f64,
    pub min_entropy_section_size: usize,
    pub suspicious_imports: Vec<SuspiciousImportRule>,
}

impl Default for PeDetectorConfig {
    fn default() -> Self {
        Self {
            high_entropy_threshold: 7.2,
            min_entropy_section_size: 256,
            suspicious_imports: default_suspicious_imports(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SuspiciousImportRule {
    pub name: String,
    pub reason: String,
    pub score: u32,
    pub severity: Severity,
}

impl Default for SuspiciousImportRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            reason: String::new(),
            score: 20,
            severity: Severity::Medium,
        }
    }
}

fn default_suspicious_imports() -> Vec<SuspiciousImportRule> {
    vec![
        SuspiciousImportRule {
            name: String::from("VirtualAlloc"),
            reason: String::from(
                "commonly used to reserve executable memory for shellcode or unpacked payloads",
            ),
            score: 20,
            severity: Severity::Medium,
        },
        SuspiciousImportRule {
            name: String::from("WriteProcessMemory"),
            reason: String::from("commonly used for process injection or memory tampering"),
            score: 20,
            severity: Severity::Medium,
        },
        SuspiciousImportRule {
            name: String::from("CreateRemoteThread"),
            reason: String::from("commonly used to launch code inside another process"),
            score: 20,
            severity: Severity::Medium,
        },
        SuspiciousImportRule {
            name: String::from("LoadLibrary"),
            reason: String::from("can be used to load a payload dynamically at runtime"),
            score: 20,
            severity: Severity::Medium,
        },
    ]
}

fn list_contains_detector_id(values: &[String], normalized_id: &str) -> bool {
    values
        .iter()
        .any(|candidate| normalize_detector_id(candidate) == normalized_id)
}

fn normalize_detector_id(value: &str) -> &str {
    value.trim()
}
