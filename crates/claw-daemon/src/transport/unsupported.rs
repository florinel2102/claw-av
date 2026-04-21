// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::runtime::ipc::{IpcCommand, IpcEventEnvelope};
use claw_app::api::{AppConfig, IocDatabase};
use claw_scanner::{ClawError, Result};
use std::io;

pub struct DaemonClient;

impl DaemonClient {
    pub async fn connect(config: &AppConfig) -> Result<Self> {
        Err(unsupported_transport_error(config))
    }

    pub async fn request(&mut self, _command: IpcCommand) -> Result<IpcEventEnvelope> {
        Err(unsupported_transport_error(&AppConfig::default()))
    }
}

pub async fn serve(config: AppConfig, _ioc_database: Option<IocDatabase>) -> Result<()> {
    Err(unsupported_transport_error(&config))
}

fn unsupported_transport_error(config: &AppConfig) -> ClawError {
    ClawError::Io {
        path: super::endpoint_io_path(config),
        source: io::Error::other(
            "persistent daemon transport is currently supported only on Unix hosts",
        ),
    }
}
