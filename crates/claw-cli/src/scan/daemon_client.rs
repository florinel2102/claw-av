// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::{ClawError, api};
use claw_client::{BlockingClient, IpcCommand, IpcEventEnvelope};
use std::path::PathBuf;

pub(crate) struct BlockingDaemonClient {
    endpoint: PathBuf,
    client: BlockingClient,
}

impl BlockingDaemonClient {
    pub(crate) fn connect(config: &api::AppConfig) -> claw_app::Result<Self> {
        let endpoint = claw_daemon::transport::endpoint_io_path(config);
        let client = BlockingClient::connect(config).map_err(|error| match error {
            claw_client::ClientError::Transport(error) => error,
            other => ClawError::Io {
                path: endpoint.clone(),
                source: std::io::Error::other(other.to_string()),
            },
        })?;

        Ok(Self { endpoint, client })
    }

    pub(crate) fn request(&mut self, command: IpcCommand) -> claw_app::Result<IpcEventEnvelope> {
        self.client.request(command).map_err(|error| match error {
            claw_client::ClientError::Transport(error) => error,
            other => ClawError::Io {
                path: self.endpoint.clone(),
                source: std::io::Error::other(other.to_string()),
            },
        })
    }
}
