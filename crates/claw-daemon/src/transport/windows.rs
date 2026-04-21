// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    runtime::ipc::{IpcCommand, IpcEventEnvelope, IpcStreamEnvelope},
    transport::{
        endpoint,
        shared::{
            io_error, request_response, run_broker, serve_connection, validate_protocol_version,
            validate_runtime_dir,
        },
    },
    watch::start_watch_service,
};
use claw_app::api::{AppConfig, IocDatabase};
use claw_scanner::{ClawError, Result};
use std::{io, path::PathBuf, time::Duration};
use tokio::{
    io::{self as tokio_io, AsyncBufReadExt, BufReader, ReadHalf, WriteHalf},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
    sync::{broadcast, mpsc, watch},
    time,
};

const ERROR_PIPE_BUSY: i32 = 231;

pub struct DaemonClient {
    path: PathBuf,
    reader: BufReader<ReadHalf<NamedPipeClient>>,
    writer: WriteHalf<NamedPipeClient>,
    next_command_id: u64,
}

impl DaemonClient {
    // Opens one client connection to the daemon's named pipe.
    pub async fn connect(config: &AppConfig) -> Result<Self> {
        let pipe_name = endpoint_name(config);
        let path = PathBuf::from(pipe_name.clone());

        let client = loop {
            match ClientOptions::new().open(&pipe_name) {
                Ok(client) => break client,
                Err(source)
                    if source.kind() == io::ErrorKind::NotFound
                        || source.raw_os_error() == Some(ERROR_PIPE_BUSY) =>
                {
                    time::sleep(Duration::from_millis(50)).await;
                }

                Err(source) => {
                    return Err(ClawError::Io {
                        path: path.clone(),
                        source,
                    });
                }
            }
        };

        let (reader, writer) = tokio_io::split(client);

        Ok(Self {
            path,
            reader: BufReader::new(reader),
            writer,
            next_command_id: 0,
        })
    }

    // Sends one IPC command over the current named pipe connection.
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
    reader: BufReader<ReadHalf<NamedPipeClient>>,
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

// Runs the named pipe server and wires accepted clients into the shared broker.
pub async fn serve(config: AppConfig, ioc_database: Option<IocDatabase>) -> Result<()> {
    let pipe_name = endpoint_name(&config);
    let path = PathBuf::from(pipe_name.clone());

    tokio::fs::create_dir_all(&config.daemon.runtime_dir)
        .await
        .map_err(|source| ClawError::Io {
            path: config.daemon.runtime_dir.clone(),
            source,
        })?;
    validate_runtime_dir(&config.daemon.runtime_dir)?;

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

    let mut server = create_server(&pipe_name, true).map_err(|source| ClawError::Io {
        path: path.clone(),
        source,
    })?;

    let mut shutdown_rx = shutdown_rx;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break Ok(()),
            result = server.connect() => {
                result.map_err(|source| ClawError::Io {
                    path: path.clone(),
                    source,
                })?;
            }
        }

        let connected = server;

        server = create_server(&pipe_name, false).map_err(|source| ClawError::Io {
            path: path.clone(),
            source,
        })?;

        let path = path.clone();
        let request_tx = request_tx.clone();
        let stream_tx = stream_tx.clone();

        tokio::spawn(async move {
            let (reader, writer) = tokio_io::split(connected);
            let _ = serve_connection(reader, writer, request_tx, stream_tx, &path).await;
        });
    }
}

// Creates one named pipe server instance; Windows accepts clients per instance.
fn create_server(pipe_name: &str, first_instance: bool) -> io::Result<NamedPipeServer> {
    let mut options = ServerOptions::new();

    options.first_pipe_instance(first_instance);
    options.create(pipe_name)
}

// Resolves the configured daemon endpoint into the concrete pipe name.
fn endpoint_name(config: &AppConfig) -> String {
    match endpoint(config) {
        crate::transport::DaemonEndpoint::WindowsPipe(name) => name,
        crate::transport::DaemonEndpoint::UnixSocket(path) => path.display().to_string(),
    }
}
