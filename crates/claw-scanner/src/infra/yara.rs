// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError, Result,
    app::config::AppConfig,
    domain::{Severity, YaraMatch, YaraValueSource},
};
use claw_core::infra::cache::SharedResourceCache;
use claw_yara::{YaraEngine as InnerYaraEngine, domain as parsed};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use tracing::debug;

#[derive(Clone)]
pub(crate) struct YaraEngine {
    inner: Arc<InnerYaraEngine>,
}

impl fmt::Debug for YaraEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YaraEngine").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum YaraEngineCacheState {
    Loaded,
    Stale,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct YaraEngineCacheStatus {
    pub rules_path: PathBuf,
    pub state: YaraEngineCacheState,
    pub compile_attempts: u64,
    pub files_tracked: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct YaraRulesFingerprint {
    files: Vec<TrackedRuleFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedRuleFile {
    path: PathBuf,
    modified: Option<SystemTime>,
    len: u64,
}

#[derive(Debug, Clone)]
struct CachedYaraEngineEntry {
    fingerprint: YaraRulesFingerprint,
    compile_attempts: u64,
    outcome: CachedYaraOutcome,
}

#[derive(Debug, Clone)]
enum CachedYaraOutcome {
    Loaded(YaraEngine),
    Stale {
        engine: YaraEngine,
        failure: CachedYaraFailure,
    },
    Failed(CachedYaraFailure),
}

#[derive(Debug, Clone)]
enum CachedYaraFailure {
    PathNotFound(PathBuf),
    NotADirectory(PathBuf),
    RuleValidationFailed { errors: usize },
    YaraCompile { path: PathBuf, message: String },
    YaraScan { path: PathBuf, message: String },
    Io { path: PathBuf, message: String },
}

static YARA_ENGINE_CACHE: SharedResourceCache<PathBuf, CachedYaraEngineEntry> =
    SharedResourceCache::new();

pub(crate) fn load_engine(config: &AppConfig) -> Result<Option<YaraEngine>> {
    if !config.yara.enabled {
        debug!("YARA disabled by configuration");
        return Ok(None);
    }

    let (rules_path, fingerprint) = rules_fingerprint(&config.rules.path)?;
    let cached_entry = read_cached_entry(&rules_path)?;

    if let Some(ref entry) = cached_entry {
        if entry.fingerprint == fingerprint {
            match &entry.outcome {
                CachedYaraOutcome::Loaded(engine) => {
                    debug!(
                        rules_path = %rules_path.display(),
                        compile_attempts = entry.compile_attempts,
                        "reusing cached YARA engine"
                    );
                    return Ok(Some(engine.clone()));
                }
                CachedYaraOutcome::Stale { engine, .. } => {
                    debug!(
                        rules_path = %rules_path.display(),
                        compile_attempts = entry.compile_attempts,
                        "reusing stale YARA engine after failed reload"
                    );
                    return Ok(Some(engine.clone()));
                }
                CachedYaraOutcome::Failed(failure) => {
                    debug!(
                        rules_path = %rules_path.display(),
                        compile_attempts = entry.compile_attempts,
                        "reusing cached YARA compilation failure"
                    );
                    return Err(failure.to_error());
                }
            }
        }
    }

    debug!(rules_path = %rules_path.display(), "loading YARA engine");
    let compile_attempts = cached_entry
        .as_ref()
        .map_or(1, |entry| entry.compile_attempts + 1);

    match compile_engine(&rules_path) {
        Ok(engine) => {
            write_cached_entry(
                rules_path.clone(),
                CachedYaraEngineEntry {
                    fingerprint,
                    compile_attempts,
                    outcome: CachedYaraOutcome::Loaded(engine.clone()),
                },
            )?;
            Ok(Some(engine))
        }
        Err(error) => {
            let failure = CachedYaraFailure::from_error(&error);
            let outcome = cached_entry
                .as_ref()
                .and_then(CachedYaraEngineEntry::last_good_engine)
                .map(|engine| CachedYaraOutcome::Stale {
                    engine,
                    failure: failure.clone(),
                })
                .unwrap_or_else(|| CachedYaraOutcome::Failed(failure));

            write_cached_entry(
                rules_path,
                CachedYaraEngineEntry {
                    fingerprint,
                    compile_attempts,
                    outcome,
                },
            )?;

            cached_entry
                .as_ref()
                .and_then(CachedYaraEngineEntry::last_good_engine)
                .map(Some)
                .ok_or(error)
        }
    }
}

pub fn inspect_engine_cache(config: &AppConfig) -> Result<Option<YaraEngineCacheStatus>> {
    if !config.yara.enabled {
        return Ok(None);
    }

    let (rules_path, _) = rules_fingerprint(&config.rules.path)?;
    let Some(entry) = read_cached_entry(&rules_path)? else {
        return Ok(None);
    };

    Ok(Some(YaraEngineCacheStatus {
        rules_path,
        state: entry.outcome.state(),
        compile_attempts: entry.compile_attempts,
        files_tracked: entry.fingerprint.files.len(),
        last_error: entry.outcome.last_error(),
    }))
}

pub fn refresh_engine_cache(config: &AppConfig) -> Result<Option<YaraEngineCacheStatus>> {
    if !config.yara.enabled {
        return Ok(None);
    }

    match load_engine(config) {
        Ok(_) => inspect_engine_cache(config),
        Err(error) => inspect_engine_cache(config).or(Err(error)),
    }
}

pub(crate) fn compile_engine(path: &Path) -> Result<YaraEngine> {
    claw_yara::compile_engine(path)
        .map(|inner| YaraEngine {
            inner: Arc::new(inner),
        })
        .map_err(super::error_map::map_yara_error)
}

impl YaraEngine {
    #[allow(dead_code)]
    pub(crate) fn scan_file(&self, path: &Path) -> Result<Vec<YaraMatch>> {
        self.inner
            .scan_file(path)
            .map(|matches| matches.into_iter().map(map_yara_match).collect())
            .map_err(super::error_map::map_yara_error)
    }

    pub(crate) fn scan_bytes(&self, source_name: &str, bytes: &[u8]) -> Result<Vec<YaraMatch>> {
        self.inner
            .scan_bytes(source_name, bytes)
            .map(|matches| matches.into_iter().map(map_yara_match).collect())
            .map_err(super::error_map::map_yara_error)
    }
}

impl CachedYaraOutcome {
    fn state(&self) -> YaraEngineCacheState {
        match self {
            Self::Loaded(_) => YaraEngineCacheState::Loaded,
            Self::Stale { .. } => YaraEngineCacheState::Stale,
            Self::Failed(_) => YaraEngineCacheState::Failed,
        }
    }

    fn last_error(&self) -> Option<String> {
        match self {
            Self::Loaded(_) => None,
            Self::Stale { failure, .. } | Self::Failed(failure) => {
                Some(failure.message().to_owned())
            }
        }
    }
}

impl CachedYaraEngineEntry {
    fn last_good_engine(&self) -> Option<YaraEngine> {
        match &self.outcome {
            CachedYaraOutcome::Loaded(engine) => Some(engine.clone()),
            CachedYaraOutcome::Stale { engine, .. } => Some(engine.clone()),
            CachedYaraOutcome::Failed(_) => None,
        }
    }
}

impl CachedYaraFailure {
    fn from_error(error: &ClawError) -> Self {
        match error {
            ClawError::PathNotFound(path) => Self::PathNotFound(path.clone()),
            ClawError::NotADirectory(path) => Self::NotADirectory(path.clone()),
            ClawError::RuleValidationFailed { errors } => {
                Self::RuleValidationFailed { errors: *errors }
            }
            ClawError::YaraCompile { path, message } => Self::YaraCompile {
                path: path.clone(),
                message: message.clone(),
            },
            ClawError::YaraScan { path, message } => Self::YaraScan {
                path: path.clone(),
                message: message.clone(),
            },
            ClawError::Io { path, source } => Self::Io {
                path: path.clone(),
                message: source.to_string(),
            },
            other => Self::Io {
                path: PathBuf::from("<yara-rules>"),
                message: other.to_string(),
            },
        }
    }

    fn to_error(&self) -> ClawError {
        match self {
            Self::PathNotFound(path) => ClawError::PathNotFound(path.clone()),
            Self::NotADirectory(path) => ClawError::NotADirectory(path.clone()),
            Self::RuleValidationFailed { errors } => {
                ClawError::RuleValidationFailed { errors: *errors }
            }
            Self::YaraCompile { path, message } => ClawError::YaraCompile {
                path: path.clone(),
                message: message.clone(),
            },
            Self::YaraScan { path, message } => ClawError::YaraScan {
                path: path.clone(),
                message: message.clone(),
            },
            Self::Io { path, message } => ClawError::Io {
                path: path.clone(),
                source: io::Error::other(message.clone()),
            },
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::PathNotFound(_) => "rules path not found",
            Self::NotADirectory(_) => "rules path is not a directory",
            Self::RuleValidationFailed { .. } => "rule validation failed",
            Self::YaraCompile { message, .. }
            | Self::YaraScan { message, .. }
            | Self::Io { message, .. } => message,
        }
    }
}

fn read_cached_entry(path: &Path) -> Result<Option<CachedYaraEngineEntry>> {
    YARA_ENGINE_CACHE.get_cloned(&path.to_path_buf(), "yara-engine-cache")
}

fn write_cached_entry(path: PathBuf, entry: CachedYaraEngineEntry) -> Result<()> {
    YARA_ENGINE_CACHE.insert(path, entry, "yara-engine-cache")
}

fn rules_fingerprint(path: &Path) -> Result<(PathBuf, YaraRulesFingerprint)> {
    let files = claw_yara::rules::rule_files(path).map_err(super::error_map::map_yara_error)?;
    let root_path = std::fs::canonicalize(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let tracked_files = files
        .into_iter()
        .map(|(_, file_path)| tracked_rule_file(&file_path))
        .collect::<Result<Vec<_>>>()?;

    Ok((
        root_path,
        YaraRulesFingerprint {
            files: tracked_files,
        },
    ))
}

fn tracked_rule_file(path: &Path) -> Result<TrackedRuleFile> {
    let metadata = fs::metadata(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok(TrackedRuleFile {
        path: path.to_path_buf(),
        modified: metadata.modified().ok(),
        len: metadata.len(),
    })
}

fn map_severity(value: parsed::Severity) -> Severity {
    match value {
        parsed::Severity::Info => Severity::Info,
        parsed::Severity::Low => Severity::Low,
        parsed::Severity::Medium => Severity::Medium,
        parsed::Severity::High => Severity::High,
        parsed::Severity::Critical => Severity::Critical,
    }
}

fn map_yara_value_source(value: parsed::YaraValueSource) -> YaraValueSource {
    match value {
        parsed::YaraValueSource::Meta => YaraValueSource::Meta,
        parsed::YaraValueSource::Default => YaraValueSource::Default,
    }
}

fn map_yara_match(value: parsed::YaraMatch) -> YaraMatch {
    YaraMatch {
        namespace: value.namespace,
        rule_name: value.rule_name,
        tags: value.tags,
        matched_patterns: value.matched_patterns,
        severity: map_severity(value.severity),
        severity_source: map_yara_value_source(value.severity_source),
        score: value.score,
        score_source: map_yara_value_source(value.score_source),
        description: value.description,
    }
}
