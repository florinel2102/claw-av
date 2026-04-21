// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_core::ClawError;
use std::{error::Error, fmt, time::Duration};

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug)]
pub enum ClientError {
    NotConnected,
    Transport(ClawError),
    Timeout {
        timeout: Duration,
    },
    DaemonFailed {
        operation: &'static str,
        message: String,
    },
    QueueFull {
        max_depth: usize,
    },
    UnexpectedResponse {
        operation: &'static str,
        message: String,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected => write!(f, "daemon client is not connected"),
            Self::Transport(error) => write!(f, "{error}"),
            Self::Timeout { timeout } => {
                write!(f, "daemon request timed out after {}", timeout.as_millis())
            }
            Self::DaemonFailed { operation, message } => {
                write!(f, "daemon {operation} failed: {message}")
            }
            Self::QueueFull { max_depth } => {
                write!(f, "daemon queue is full (max depth {max_depth})")
            }
            Self::UnexpectedResponse { operation, message } => {
                write!(f, "unexpected daemon {operation} response: {message}")
            }
        }
    }
}

impl Error for ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::NotConnected
            | Self::Timeout { .. }
            | Self::DaemonFailed { .. }
            | Self::QueueFull { .. }
            | Self::UnexpectedResponse { .. } => None,
        }
    }
}

impl From<ClawError> for ClientError {
    fn from(value: ClawError) -> Self {
        Self::Transport(value)
    }
}
