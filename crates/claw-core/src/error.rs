// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::{error::Error, fmt, io, path::PathBuf};

pub type Result<T> = std::result::Result<T, ClawError>;

#[derive(Debug)]
pub enum ClawError {
    PathNotFound(PathBuf),
    NotAFile(PathBuf),
    NotADirectory(PathBuf),
    UnsupportedPath(PathBuf),
    FileTooLarge {
        path: PathBuf,
        size: u64,
        max_size_mb: u64,
    },
    QuarantineEntryNotFound(String),
    QuarantineEntryDeleted(String),
    QuarantineFormat {
        path: PathBuf,
        message: String,
    },
    QuarantineIntegrity {
        artifact_id: String,
        message: String,
    },
    ConfigParse {
        path: PathBuf,
        message: String,
    },
    ConfigWrite {
        path: PathBuf,
        message: String,
    },
    RuleValidationFailed {
        errors: usize,
    },
    YaraCompile {
        path: PathBuf,
        message: String,
    },
    YaraScan {
        path: PathBuf,
        message: String,
    },
    ArchiveParse {
        path: PathBuf,
        message: String,
    },
    Database {
        path: PathBuf,
        message: String,
    },

    InvalidIocEntry {
        path: PathBuf,
        line: usize,
        value: String,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },

    Json(serde_json::Error),
}

//Implement trait Display for ClawError to provide user-friendly error messages.
impl fmt::Display for ClawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathNotFound(path) => {
                write!(f, "file not found: {}", path.display())
            }
            Self::NotAFile(path) => {
                write!(f, "path is not a regular file: {}", path.display())
            }
            Self::NotADirectory(path) => {
                write!(f, "path is not a directory: {}", path.display())
            }
            Self::UnsupportedPath(path) => {
                write!(f, "path is not a supported scan target: {}", path.display())
            }
            Self::FileTooLarge {
                path,
                size,
                max_size_mb,
            } => {
                write!(
                    f,
                    "file exceeds configured max size ({} bytes > {} MB): {}",
                    size,
                    max_size_mb,
                    path.display()
                )
            }
            Self::QuarantineEntryNotFound(artifact_id) => {
                write!(f, "quarantine entry not found: {artifact_id}")
            }
            Self::QuarantineEntryDeleted(artifact_id) => {
                write!(
                    f,
                    "quarantine entry is deleted and the stored artifact is no longer available: {artifact_id}"
                )
            }
            Self::QuarantineFormat { path, message } => {
                write!(
                    f,
                    "invalid quarantine storage at {}: {message}",
                    path.display()
                )
            }
            Self::QuarantineIntegrity {
                artifact_id,
                message,
            } => {
                write!(
                    f,
                    "quarantine integrity check failed for {artifact_id}: {message}"
                )
            }
            Self::ConfigParse { path, message } => {
                write!(f, "failed to parse config {}: {message}", path.display())
            }
            Self::ConfigWrite { path, message } => {
                write!(f, "failed to write config {}: {message}", path.display())
            }
            Self::RuleValidationFailed { errors } => {
                write!(f, "rule validation failed with {errors} error(s)")
            }
            Self::YaraCompile { path, message } => {
                write!(
                    f,
                    "failed to compile YARA rules from {}: {message}",
                    path.display()
                )
            }
            Self::YaraScan { path, message } => {
                write!(
                    f,
                    "failed to run YARA scan on {}: {message}",
                    path.display()
                )
            }
            Self::ArchiveParse { path, message } => {
                write!(f, "failed to parse archive {}: {message}", path.display())
            }
            Self::Database { path, message } => {
                write!(f, "database error at {}: {message}", path.display())
            }
            Self::InvalidIocEntry { path, line, value } => {
                write!(
                    f,
                    "invalid IOC entry in {} at line {}: {}",
                    path.display(),
                    line,
                    value
                )
            }
            Self::Io { path, source } => {
                write!(f, "failed to process {}: {source}", path.display())
            }
            Self::Json(source) => write!(f, "failed to serialize report as JSON: {source}"),
        }
    }
}

impl Error for ClawError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json(source) => Some(source),
            Self::PathNotFound(_)
            | Self::NotAFile(_)
            | Self::NotADirectory(_)
            | Self::UnsupportedPath(_)
            | Self::FileTooLarge { .. }
            | Self::QuarantineEntryNotFound(_)
            | Self::QuarantineEntryDeleted(_)
            | Self::QuarantineFormat { .. }
            | Self::QuarantineIntegrity { .. }
            | Self::ConfigParse { .. }
            | Self::ConfigWrite { .. }
            | Self::RuleValidationFailed { .. }
            | Self::YaraCompile { .. }
            | Self::YaraScan { .. }
            | Self::ArchiveParse { .. }
            | Self::Database { .. }
            | Self::InvalidIocEntry { .. } => None,
        }
    }
}

impl ClawError {
    pub fn is_skippable(&self) -> bool {
        matches!(
            self,
            Self::PathNotFound(_)
                | Self::NotAFile(_)
                | Self::UnsupportedPath(_)
                | Self::FileTooLarge { .. }
        )
    }
}
