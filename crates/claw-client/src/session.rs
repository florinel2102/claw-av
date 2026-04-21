// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{AppConfig, Client, ClientError, Result};
use claw_core::ClawError;
use claw_daemon::transport::endpoint_io_path;
use claw_ipc::{IpcBootstrapState, IpcStreamEnvelope};
use std::{fmt, io, time::Duration};
use tokio::time::{sleep, timeout};

pub struct BootstrapSession {
    client: Client,
    state: IpcBootstrapState,
    event_stream: crate::EventSubscription,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStartupPolicy {
    AttachOnly,
    LaunchIfUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStartupStage {
    Connect,
    BootstrapState,
    EventStream,
}

impl DaemonStartupStage {
    fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::BootstrapState => "bootstrap snapshot",
            Self::EventStream => "event stream",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStartupFailureKind {
    Unavailable,
    Incompatible,
    StaleConnection,
}

impl DaemonStartupFailureKind {
    fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Incompatible => "incompatible",
            Self::StaleConnection => "stale",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonStartupFailure {
    pub kind: DaemonStartupFailureKind,
    pub stage: DaemonStartupStage,
    pub endpoint: String,
    pub message: String,
}

impl DaemonStartupFailure {
    pub fn from_client_error(
        config: &AppConfig,
        stage: DaemonStartupStage,
        error: ClientError,
    ) -> Self {
        let endpoint = endpoint_io_path(config).display().to_string();
        let kind = classify_client_error(stage, &error);

        Self {
            kind,
            stage,
            endpoint,
            message: error.to_string(),
        }
    }
}

impl fmt::Display for DaemonStartupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "daemon {} at {} while trying to {}: {}",
            self.kind.label(),
            self.endpoint,
            self.stage.label(),
            self.message
        )
    }
}

impl std::error::Error for DaemonStartupFailure {}

pub enum DaemonStartupDecision {
    Attached(BootstrapSession),
    LaunchRequired(DaemonStartupFailure),
    FailFast(DaemonStartupFailure),
}

impl BootstrapSession {
    pub async fn connect(config: &AppConfig) -> Result<Self> {
        let (client, state, event_stream) = Self::connect_parts(config).await?;
        Ok(Self {
            client,
            state,
            event_stream,
        })
    }

    pub async fn connect_with_policy(
        config: &AppConfig,
        policy: DaemonStartupPolicy,
        stage_timeout: Duration,
    ) -> DaemonStartupDecision {
        match Self::probe_parts(config, stage_timeout).await {
            Ok((client, state, event_stream)) => DaemonStartupDecision::Attached(Self {
                client,
                state,
                event_stream,
            }),
            Err((stage, error)) => {
                let failure = DaemonStartupFailure::from_client_error(config, stage, error);
                if matches!(policy, DaemonStartupPolicy::LaunchIfUnavailable)
                    && failure.stage == DaemonStartupStage::Connect
                    && failure.kind == DaemonStartupFailureKind::Unavailable
                {
                    DaemonStartupDecision::LaunchRequired(failure)
                } else {
                    DaemonStartupDecision::FailFast(failure)
                }
            }
        }
    }

    pub async fn reconnect(&mut self, config: &AppConfig) -> Result<()> {
        let (client, state, event_stream) = Self::connect_parts(config).await?;

        self.client = client;
        self.state = state;
        self.event_stream = event_stream;
        Ok(())
    }

    pub fn bootstrap_state(&self) -> &IpcBootstrapState {
        &self.state
    }

    pub fn client_mut(&mut self) -> &mut Client {
        &mut self.client
    }

    pub async fn recv_event(&mut self) -> Result<Option<IpcStreamEnvelope>> {
        self.event_stream.recv().await.map_err(ClientError::from)
    }

    async fn connect_parts(
        config: &AppConfig,
    ) -> Result<(Client, IpcBootstrapState, crate::EventSubscription)> {
        let mut last_error: Option<ClientError> = None;

        for _ in 0..100 {
            match Client::connect(config).await {
                Ok(mut client) => match client.load_bootstrap_state().await {
                    Ok(state) => match Client::open_event_stream(config).await {
                        Ok(event_stream) => return Ok((client, state, event_stream)),
                        Err(error) => last_error = Some(error),
                    },
                    Err(error) => last_error = Some(error),
                },
                Err(error) => last_error = Some(error),
            }

            sleep(Duration::from_millis(50)).await;
        }

        Err(last_error.unwrap_or(ClientError::NotConnected))
    }

    async fn probe_parts(
        config: &AppConfig,
        stage_timeout: Duration,
    ) -> std::result::Result<
        (Client, IpcBootstrapState, crate::EventSubscription),
        (DaemonStartupStage, ClientError),
    > {
        let mut client = match timeout(stage_timeout, Client::connect(config)).await {
            Ok(Ok(client)) => client,
            Ok(Err(error)) => return Err((DaemonStartupStage::Connect, error)),
            Err(_) => {
                return Err((
                    DaemonStartupStage::Connect,
                    ClientError::Timeout {
                        timeout: stage_timeout,
                    },
                ));
            }
        };

        let state = match timeout(stage_timeout, client.load_bootstrap_state()).await {
            Ok(Ok(state)) => state,
            Ok(Err(error)) => return Err((DaemonStartupStage::BootstrapState, error)),
            Err(_) => {
                return Err((
                    DaemonStartupStage::BootstrapState,
                    ClientError::Timeout {
                        timeout: stage_timeout,
                    },
                ));
            }
        };

        let event_stream = match timeout(stage_timeout, Client::open_event_stream(config)).await {
            Ok(Ok(event_stream)) => event_stream,
            Ok(Err(error)) => return Err((DaemonStartupStage::EventStream, error)),
            Err(_) => {
                return Err((
                    DaemonStartupStage::EventStream,
                    ClientError::Timeout {
                        timeout: stage_timeout,
                    },
                ));
            }
        };

        Ok((client, state, event_stream))
    }
}

fn classify_client_error(stage: DaemonStartupStage, error: &ClientError) -> DaemonStartupFailureKind {
    match error {
        ClientError::Timeout { .. } => match stage {
            DaemonStartupStage::Connect => DaemonStartupFailureKind::Unavailable,
            DaemonStartupStage::BootstrapState | DaemonStartupStage::EventStream => {
                DaemonStartupFailureKind::StaleConnection
            }
        },
        ClientError::Transport(error) => match error {
            ClawError::Io { source, .. } => classify_io_error(stage, source.kind()),
            ClawError::Json(_) => DaemonStartupFailureKind::Incompatible,
            _ => match stage {
                DaemonStartupStage::Connect => DaemonStartupFailureKind::Unavailable,
                DaemonStartupStage::BootstrapState | DaemonStartupStage::EventStream => {
                    DaemonStartupFailureKind::StaleConnection
                }
            },
        },
        ClientError::UnexpectedResponse { .. } => DaemonStartupFailureKind::Incompatible,
        ClientError::DaemonFailed { .. } => DaemonStartupFailureKind::StaleConnection,
        ClientError::QueueFull { .. } => DaemonStartupFailureKind::StaleConnection,
        ClientError::NotConnected => DaemonStartupFailureKind::StaleConnection,
    }
}

fn classify_io_error(
    stage: DaemonStartupStage,
    kind: io::ErrorKind,
) -> DaemonStartupFailureKind {
    match kind {
        io::ErrorKind::InvalidData => DaemonStartupFailureKind::Incompatible,
        io::ErrorKind::NotFound
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::PermissionDenied
        | io::ErrorKind::TimedOut => match stage {
            DaemonStartupStage::Connect => DaemonStartupFailureKind::Unavailable,
            DaemonStartupStage::BootstrapState | DaemonStartupStage::EventStream => {
                DaemonStartupFailureKind::StaleConnection
            }
        },
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::NotConnected
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::Interrupted
        | io::ErrorKind::WriteZero
        | io::ErrorKind::Unsupported
        | io::ErrorKind::AddrInUse
        | io::ErrorKind::OutOfMemory
        | io::ErrorKind::Other => DaemonStartupFailureKind::StaleConnection,
        _ => match stage {
            DaemonStartupStage::Connect => DaemonStartupFailureKind::Unavailable,
            DaemonStartupStage::BootstrapState | DaemonStartupStage::EventStream => {
                DaemonStartupFailureKind::StaleConnection
            }
        },
    }
}
