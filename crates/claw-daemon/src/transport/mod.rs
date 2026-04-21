// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api::AppConfig;
use std::path::PathBuf;

mod shared;
#[cfg(unix)]
mod unix;
#[cfg(not(any(unix, windows)))]
mod unsupported;
#[cfg(windows)]
mod windows;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonEndpoint {
    UnixSocket(PathBuf),
    WindowsPipe(String),
}

impl DaemonEndpoint {
    pub fn display(&self) -> String {
        match self {
            Self::UnixSocket(path) => path.display().to_string(),
            Self::WindowsPipe(name) => name.clone(),
        }
    }
}

#[cfg(unix)]
pub fn endpoint(config: &AppConfig) -> DaemonEndpoint {
    DaemonEndpoint::UnixSocket(config.daemon.runtime_dir.join("claw-daemon.sock"))
}

#[cfg(windows)]
pub fn endpoint(_config: &AppConfig) -> DaemonEndpoint {
    DaemonEndpoint::WindowsPipe(String::from(r"\\.\pipe\claw-daemon"))
}

#[cfg(not(any(unix, windows)))]
pub fn endpoint(config: &AppConfig) -> DaemonEndpoint {
    DaemonEndpoint::UnixSocket(config.daemon.runtime_dir.join("claw-daemon.sock"))
}

pub fn endpoint_io_path(config: &AppConfig) -> PathBuf {
    match endpoint(config) {
        DaemonEndpoint::UnixSocket(path) => path,
        DaemonEndpoint::WindowsPipe(name) => PathBuf::from(name),
    }
}

#[cfg(unix)]
pub(crate) fn endpoint_path(config: &AppConfig) -> PathBuf {
    match endpoint(config) {
        DaemonEndpoint::UnixSocket(path) => path,
        DaemonEndpoint::WindowsPipe(_) => unreachable!("unix builds should resolve unix sockets"),
    }
}

#[cfg(unix)]
pub use unix::{DaemonClient, EventSubscription, serve};
#[cfg(not(any(unix, windows)))]
pub use unsupported::{DaemonClient, serve};
#[cfg(windows)]
pub use windows::{DaemonClient, EventSubscription, serve};
