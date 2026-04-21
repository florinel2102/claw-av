// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::runtime::ipc::{IpcCommand, IpcEventEnvelope, IpcStreamEnvelope};
use crate::{
    transport::{
        endpoint_path,
        shared::{
            io_error, request_response, run_broker, serve_connection, validate_protocol_version,
            validate_runtime_dir,
        },
    },
    watch::start_watch_service,
};
use claw_app::api::{AppConfig, IocDatabase};
use claw_scanner::{ClawError, Result};
use std::{io, path::Path, path::PathBuf};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{broadcast, mpsc, watch},
};

pub struct DaemonClient {
    path: PathBuf,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    next_command_id: u64,
}

impl DaemonClient {
    // Opens one client connection to the daemon's unix socket.
    pub async fn connect(config: &AppConfig) -> Result<Self> {
        let path = endpoint_path(config);

        let stream = UnixStream::connect(&path)
            .await
            .map_err(|source| ClawError::Io {
                path: path.clone(),
                source,
            })?;

        let (reader, writer) = stream.into_split();

        Ok(Self {
            path,
            reader: BufReader::new(reader),
            writer,
            next_command_id: 0,
        })
    }

    // Sends one IPC command over the current unix socket connection.
    pub async fn request(&mut self, command: IpcCommand) -> Result<IpcEventEnvelope> {
        request_response(
            &mut self.reader,
            &mut self.writer,
            &self.path,
            &mut self.next_command_id,
            command,
        )
        .await
    }

    pub async fn subscribe_events(mut self) -> Result<EventSubscription> {
        let response = request_response(
            &mut self.reader,
            &mut self.writer,
            &self.path,
            &mut self.next_command_id,
            IpcCommand::SubscribeEvents,
        )
        .await?;

        match response.kind {
            claw_ipc::IpcEventKind::Completed {
                event: claw_ipc::IpcEvent::SubscriptionReady { .. },
            } => Ok(EventSubscription {
                path: self.path,
                reader: self.reader,
            }),
            _other => Err(io_error(&self.path, "unexpected subscribe response")),
        }
    }
}

pub struct EventSubscription {
    path: PathBuf,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
}

impl EventSubscription {
    pub async fn recv(&mut self) -> Result<Option<IpcStreamEnvelope>> {
        let mut line = String::new();
        let read = self
            .reader
            .read_line(&mut line)
            .await
            .map_err(|source| ClawError::Io {
                path: self.path.clone(),
                source,
            })?;

        if read == 0 {
            return Ok(None);
        }

        let envelope = IpcStreamEnvelope::from_json_line(&line)?;
        validate_protocol_version(&self.path, envelope.protocol_version)?;
        Ok(Some(envelope))
    }
}

// Runs the unix socket server and wires accepted clients into the shared broker.
pub async fn serve(config: AppConfig, ioc_database: Option<IocDatabase>) -> Result<()> {
    let path = endpoint_path(&config);

    tokio::fs::create_dir_all(&config.daemon.runtime_dir)
        .await
        .map_err(|source| ClawError::Io {
            path: config.daemon.runtime_dir.clone(),
            source,
        })?;
    validate_runtime_dir(&config.daemon.runtime_dir)?;

    prepare_socket_path(&path).await?;

    let listener = UnixListener::bind(&path).map_err(|source| ClawError::Io {
        path: path.clone(),
        source,
    })?;

    let _guard = SocketGuard { path: path.clone() };

    let (request_tx, request_rx) = mpsc::unbounded_channel();
    let (submission_tx, submission_rx) = mpsc::unbounded_channel();
    let (stream_tx, _stream_rx) = broadcast::channel(1024);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let broker_shutdown_rx = shutdown_rx.clone();

    let _watch_service = start_watch_service(config.clone(), submission_tx)?;

    tokio::spawn(run_broker(
        config,
        ioc_database,
        stream_tx.clone(),
        request_rx,
        submission_rx,
        shutdown_tx,
        broker_shutdown_rx,
    ));

    let mut shutdown_rx = shutdown_rx;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break Ok(()),
            result = listener.accept() => {
                let (stream, _) = result.map_err(|source| ClawError::Io {
                    path: path.clone(),
                    source,
                })?;
                let path = path.clone();
                let request_tx = request_tx.clone();
                let stream_tx = stream_tx.clone();

                tokio::spawn(async move {
                    let (reader, writer) = stream.into_split();
                    let _ = serve_connection(reader, writer, request_tx, stream_tx, &path).await;
                });
            }
        }
    }
}

// Reuses a stale socket path, but fails fast if another daemon is alive.
async fn prepare_socket_path(path: &Path) -> Result<()> {
    match tokio::fs::metadata(path).await {
        Ok(_) => {
            let stale = UnixStream::connect(path).await.is_err();
            if stale {
                tokio::fs::remove_file(path)
                    .await
                    .map_err(|source| ClawError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
            } else {
                return Err(io_error(path, "daemon socket is already in use"));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ClawError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    Ok(())
}

// Removes the socket path on shutdown so the next daemon can bind cleanly.
struct SocketGuard {
    path: PathBuf,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
