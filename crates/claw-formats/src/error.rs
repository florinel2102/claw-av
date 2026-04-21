// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::{error::Error, fmt, io, path::PathBuf};

pub type Result<T> = std::result::Result<T, ClawError>;

#[derive(Debug)]
pub enum ClawError {
    Io { path: PathBuf, source: io::Error },
    ArchiveParse { path: PathBuf, message: String },
}

impl fmt::Display for ClawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to process {}: {source}", path.display())
            }
            Self::ArchiveParse { path, message } => {
                write!(f, "failed to parse archive {}: {message}", path.display())
            }
        }
    }
}

impl Error for ClawError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::ArchiveParse { .. } => None,
        }
    }
}
