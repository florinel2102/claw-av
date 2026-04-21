// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::{error::Error, fmt, io, path::PathBuf};

pub type Result<T> = std::result::Result<T, ClawError>;

#[derive(Debug)]
pub enum ClawError {
    PathNotFound(PathBuf),
    NotADirectory(PathBuf),
    RuleValidationFailed { errors: usize },
    YaraCompile { path: PathBuf, message: String },
    YaraScan { path: PathBuf, message: String },
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for ClawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathNotFound(path) => write!(f, "file not found: {}", path.display()),
            Self::NotADirectory(path) => {
                write!(f, "path is not a directory: {}", path.display())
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
            Self::Io { path, source } => {
                write!(f, "failed to process {}: {source}", path.display())
            }
        }
    }
}

impl Error for ClawError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::PathNotFound(_)
            | Self::NotADirectory(_)
            | Self::RuleValidationFailed { .. }
            | Self::YaraCompile { .. }
            | Self::YaraScan { .. } => None,
        }
    }
}
